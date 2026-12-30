//! Native Shell (`nshm`) bindings exposing `Ssh`, `SshSession`, `SshShell`, and
//! `PortForwardHandle` under `"nsh-ssh"` with `Access` capability enforcement.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use libsshc::{
    AuthMethod, EngineInfo, ExecOptions, ExecResult, ForwardInfo, HostKeyPolicy, JumpHostConfig,
    KnownHostEntry, KnownHostsStore, ProxyJumpHop, ResolvedHostConfig, SessionInfo, SftpDirEntry, SftpStat,
    ShellEvent, ShellOptions, SshAuthConfig, SshConfig, SshConnectOptions, SshError, TransferOptions,
    TransferResult,
};
use nsh_core::access::FileRefusal;
use nsh_core::element::{Instance, JsError, System, class, module};

fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Authorizes an SSH network connection or port-forwarding endpoint against
/// `capabilities.network.sockets` (or unrestricted standalone access).
pub fn authorize_network_access(
    sys: &System,
    host: &str,
    port: u16,
    operation: &str,
) -> Result<(), SshError> {
    let clean_host = host.trim();
    if clean_host.is_empty() {
        return Err(SshError::InvalidArgument(format!(
            "nsh-ssh.{operation}() requires a non-empty host"
        )));
    }
    if sys.access.allows_socket(clean_host, port) {
        return Ok(());
    }
    let resource = format_host_port(clean_host, port);
    Err(SshError::AccessDenied {
        message: format!(
            "nsh-ssh.{operation}({resource}) is not granted: allow `{resource}` in capabilities.network.sockets in nsh.json"
        ),
        capability: "network".to_owned(),
        target: resource,
    })
}

/// Authorizes and canonicalizes a local filesystem path against `capabilities.fs.read` or
/// `capabilities.fs.write`, rejecting symlink escapes and `..` traversal outside granted roots.
pub fn authorize_file_access(
    sys: &System,
    path: &str,
    write: bool,
    operation: &str,
) -> Result<PathBuf, SshError> {
    if path.is_empty() || path.contains('\0') {
        return Err(SshError::InvalidArgument(format!(
            "nsh-ssh.{operation}() received an invalid file path"
        )));
    }
    if !nsh_core::access::native_files(sys.os) {
        return Err(SshError::AccessDenied {
            message: format!(
                "nsh-ssh.{operation}() native filesystem access is unavailable on this platform"
            ),
            capability: if write { "fs.write" } else { "fs.read" }.to_owned(),
            target: path.to_owned(),
        });
    }

    let data_dir = sys.data_dir.clone().unwrap_or_default();
    let capability = if write { "fs.write" } else { "fs.read" };

    sys.access
        .authorize_file_with_paths(Path::new(path), &data_dir, &sys.paths, write)
        .map_err(|refusal| match refusal {
            FileRefusal::NotGranted(msg) => SshError::AccessDenied {
                message: format!("nsh-ssh.{operation}() {capability} access to `{path}` denied: {msg}"),
                capability: capability.to_owned(),
                target: path.to_owned(),
            },
            FileRefusal::Invalid(msg) => SshError::AccessDenied {
                message: format!("nsh-ssh.{operation}() rejected path `{path}`: {msg}"),
                capability: capability.to_owned(),
                target: path.to_owned(),
            },
            other => SshError::AccessDenied {
                message: format!("nsh-ssh.{operation}() {capability} access to `{path}` denied: {other}"),
                capability: capability.to_owned(),
                target: path.to_owned(),
            },
        })
}

fn path_to_utf8_string(path: &Path, operation: &str) -> Result<String, SshError> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        SshError::InvalidArgument(format!(
            "nsh-ssh.{operation}() resolved path contains non-UTF-8 bytes and cannot be represented safely"
        ))
    })
}

fn authorize_auth_files(sys: &System, auth: &mut SshAuthConfig, operation: &str) -> Result<(), SshError> {
    if auth.method == AuthMethod::PrivateKeyFile {
        let raw_path = auth.private_key_path.as_deref().ok_or_else(|| {
            SshError::InvalidArgument(
                "privateKeyFile authentication requires `auth.privateKeyPath`".to_owned(),
            )
        })?;
        let resolved = authorize_file_access(sys, raw_path, false, operation)?;
        auth.private_key_path = Some(path_to_utf8_string(&resolved, operation)?);
    }
    Ok(())
}

fn authorize_known_hosts_path(
    sys: &System,
    policy: HostKeyPolicy,
    known_hosts_path: &mut Option<String>,
    operation: &str,
) -> Result<(), SshError> {
    if policy == HostKeyPolicy::Insecure {
        return Ok(());
    }
    let candidate = match known_hosts_path.as_deref() {
        Some(p) => p.to_owned(),
        None => {
            let default_path = libsshc::default_known_hosts_path().ok_or_else(|| {
                SshError::InvalidArgument("known_hosts path was omitted and HOME is unavailable".to_owned())
            })?;
            path_to_utf8_string(&default_path, operation)?
        },
    };
    let resolved = authorize_file_access(sys, &candidate, false, operation)?;
    if policy == HostKeyPolicy::AcceptNew {
        let _ = authorize_file_access(sys, &candidate, true, operation)?;
    }
    *known_hosts_path = Some(path_to_utf8_string(&resolved, operation)?);
    Ok(())
}

fn authorize_connect_options(
    sys: &System,
    options: &mut SshConnectOptions,
    operation: &str,
) -> Result<(), SshError> {
    options.host = options.host.trim().to_owned();
    let target_port = options.port.unwrap_or(22);
    authorize_network_access(sys, &options.host, target_port, operation)?;
    authorize_auth_files(sys, &mut options.auth, operation)?;
    authorize_known_hosts_path(
        sys,
        options.host_key_policy.unwrap_or_default(),
        &mut options.known_hosts_path,
        operation,
    )?;

    if let Some(jumps) = options.jump_hosts.as_mut() {
        for jump in jumps {
            authorize_jump_hop(sys, jump, operation)?;
        }
    }
    Ok(())
}

fn authorize_jump_hop(sys: &System, jump: &mut JumpHostConfig, operation: &str) -> Result<(), SshError> {
    jump.host = jump.host.trim().to_owned();
    authorize_network_access(sys, &jump.host, jump.port.unwrap_or(22), operation)?;
    authorize_auth_files(sys, &mut jump.auth, operation)?;
    authorize_known_hosts_path(
        sys,
        jump.host_key_policy.unwrap_or_default(),
        &mut jump.known_hosts_path,
        operation,
    )?;
    Ok(())
}

/// Top-level SSHv2 utility module exposed as `Ssh` under `"nsh-ssh"`.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct Ssh;

#[module]
impl Ssh {
    /// Returns metadata describing the embedded pure-Rust `libsshc` engine.
    pub fn engine_info() -> EngineInfo {
        libsshc::engine_info()
    }

    /// Connects and authenticates a new [`SshSession`].
    pub async fn connect(mut options: SshConnectOptions, sys: System) -> Result<SshSession, JsError> {
        authorize_connect_options(&sys, &mut options, "connect")?;
        let inner = libsshc::SshSession::connect(options).await?;
        Ok(SshSession { inner })
    }

    /// Parses an OpenSSH `config` string in memory and resolves effective settings for `alias`.
    pub fn parse_host_config(config_text: String, alias: String) -> ResolvedHostConfig {
        libsshc::resolve_host_config_from_str(&config_text, &alias)
    }

    /// Loads an OpenSSH config file (defaulting to `~/.ssh/config`) and resolves `alias`.
    ///
    /// Requires `capabilities.fs.read` for the target config path.
    pub fn resolve_host_config(
        alias: String,
        config_path: Option<String>,
        sys: System,
    ) -> Result<ResolvedHostConfig, JsError> {
        let candidate = match config_path {
            Some(path) => path,
            None => {
                let default_path = libsshc::default_ssh_config_path().ok_or_else(|| {
                    SshError::InvalidArgument("ssh config path omitted and HOME is unavailable".to_owned())
                })?;
                path_to_utf8_string(&default_path, "resolveHostConfig")?
            },
        };
        let resolved = authorize_file_access(&sys, &candidate, false, "resolveHostConfig")?;
        let cfg = SshConfig::load(&resolved)?;
        Ok(cfg.resolve(&alias))
    }

    /// Parses an OpenSSH `ProxyJump` comma-separated bastion specification.
    pub fn parse_proxy_jump(spec: String) -> Result<Vec<ProxyJumpHop>, JsError> {
        libsshc::parse_proxy_jump_spec(&spec).map_err(Into::into)
    }

    /// Parses OpenSSH `known_hosts` text in memory and returns all valid entries with SHA-256 fingerprints.
    pub fn parse_known_hosts(content: String) -> Vec<KnownHostEntry> {
        KnownHostsStore::parse(&content).entries().to_vec()
    }

    /// Loads and parses a `known_hosts` file from disk (defaulting to `~/.ssh/known_hosts`).
    ///
    /// Requires `capabilities.fs.read` for the target path.
    pub fn read_known_hosts(path: Option<String>, sys: System) -> Result<Vec<KnownHostEntry>, JsError> {
        let candidate = match path {
            Some(p) => p,
            None => {
                let default_path = libsshc::default_known_hosts_path().ok_or_else(|| {
                    SshError::InvalidArgument("known_hosts path omitted and HOME is unavailable".to_owned())
                })?;
                path_to_utf8_string(&default_path, "readKnownHosts")?
            },
        };
        let resolved = authorize_file_access(&sys, &candidate, false, "readKnownHosts")?;
        Ok(KnownHostsStore::load(&resolved)?.entries().to_vec())
    }

    /// Computes the OpenSSH `SHA256:...` fingerprint of a base64-encoded wire-format public key blob.
    pub fn fingerprint_sha256(key_base64: String) -> Result<String, JsError> {
        libsshc::fingerprint_sha256_from_base64(&key_base64).map_err(Into::into)
    }
}

/// Active SSH port forward tunnel (`-L`, `-R`, or `-D` SOCKS5) exposed to JS/TSX.
#[class]
pub struct PortForwardHandle {
    inner: Arc<libsshc::PortForwardHandle>,
}

impl PortForwardHandle {
    /// Wraps a core [`libsshc::PortForwardHandle`].
    pub fn from_core(inner: libsshc::PortForwardHandle) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

#[class]
impl PortForwardHandle {
    /// Metadata describing this port forward tunnel.
    #[getter]
    pub fn info(&self) -> ForwardInfo {
        self.inner.info()
    }

    /// Whether this tunnel is currently active.
    #[getter]
    pub fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// Effective bound listening port.
    #[getter]
    pub fn bind_port(&self) -> u16 {
        self.inner.bind_port()
    }

    /// Cleanly stops the forward tunnel and releases its listener (idempotent).
    pub async fn stop(this: Instance<Self>) -> Result<(), JsError> {
        let handle = this.with(|fwd| Arc::clone(&fwd.inner));
        handle.stop().await.map_err(Into::into)
    }
}

/// Interactive PTY shell handle opened from an [`SshSession`].
#[class]
pub struct SshShell {
    inner: libsshc::SshShell,
}

#[class]
impl SshShell {
    /// Whether this shell channel is still open.
    #[getter]
    pub fn is_open(&self) -> bool {
        self.inner.is_open()
    }

    /// Writes UTF-8 text to the remote PTY shell standard input.
    pub async fn write(this: Instance<Self>, text: String) -> Result<(), JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.write(text.as_bytes()).await.map_err(Into::into)
    }

    /// Writes raw bytes to the remote PTY shell standard input.
    pub async fn write_bytes(this: Instance<Self>, data: Vec<u8>) -> Result<(), JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.write(&data).await.map_err(Into::into)
    }

    /// Resizes the remote PTY window (`cols` x `rows`).
    pub async fn resize(this: Instance<Self>, cols: u32, rows: u32) -> Result<(), JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.resize(cols, rows).await.map_err(Into::into)
    }

    /// Waits up to `timeoutMs` for the next [`ShellEvent`], returning `null` on timeout.
    pub async fn read(this: Instance<Self>, timeout_ms: Option<u32>) -> Result<Option<ShellEvent>, JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.read_event(timeout_ms).await.map_err(Into::into)
    }

    /// Drains all currently queued [`ShellEvent`]s without waiting.
    pub async fn poll_events(this: Instance<Self>) -> Result<Vec<ShellEvent>, JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.poll_events().await.map_err(Into::into)
    }

    /// Closes the interactive PTY shell cleanly (idempotent).
    pub async fn close(this: Instance<Self>) -> Result<(), JsError> {
        let shell = this.with(|s| s.inner.clone());
        shell.close().await.map_err(Into::into)
    }
}

/// Authenticated SSHv2 client session class exposed to JS/TSX under `"nsh-ssh"`.
#[class]
pub struct SshSession {
    inner: libsshc::SshSession,
}

#[class]
impl SshSession {
    /// Connects and authenticates a new SSHv2 session.
    pub async fn connect(mut options: SshConnectOptions, sys: System) -> Result<Self, JsError> {
        authorize_connect_options(&sys, &mut options, "SshSession.connect")?;
        let inner = libsshc::SshSession::connect(options).await?;
        Ok(Self { inner })
    }

    /// Session connection and verified host key metadata.
    #[getter]
    pub fn info(&self) -> SessionInfo {
        self.inner.info()
    }

    /// Whether the underlying SSH transport is connected.
    #[getter]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Executes a command on the remote host and returns captured output and exit status.
    pub async fn exec(
        this: Instance<Self>,
        command: String,
        options: Option<ExecOptions>,
    ) -> Result<ExecResult, JsError> {
        let session = this.with(|s| s.inner.clone());
        session
            .exec(&command, options.unwrap_or_default())
            .await
            .map_err(Into::into)
    }

    /// Opens an interactive PTY shell session.
    pub async fn open_shell(
        this: Instance<Self>,
        options: Option<ShellOptions>,
    ) -> Result<SshShell, JsError> {
        let session = this.with(|s| s.inner.clone());
        let shell = session.open_shell(options.unwrap_or_default()).await?;
        Ok(SshShell { inner: shell })
    }

    /// Queries SFTP metadata for a remote path.
    pub async fn sftp_stat(this: Instance<Self>, path: String) -> Result<SftpStat, JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_stat(&path).await.map_err(Into::into)
    }

    /// Lists entries inside a remote directory over SFTP.
    pub async fn sftp_list_dir(this: Instance<Self>, path: String) -> Result<Vec<SftpDirEntry>, JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_list_dir(&path).await.map_err(Into::into)
    }

    /// Creates a remote directory over SFTP.
    pub async fn sftp_mkdir(this: Instance<Self>, path: String) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_mkdir(&path).await.map_err(Into::into)
    }

    /// Removes a remote file or empty directory over SFTP.
    pub async fn sftp_remove(this: Instance<Self>, path: String) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_remove(&path).await.map_err(Into::into)
    }

    /// Renames a remote file or directory over SFTP.
    pub async fn sftp_rename(this: Instance<Self>, from: String, to: String) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_rename(&from, &to).await.map_err(Into::into)
    }

    /// Reads an entire remote file as raw bytes over SFTP.
    pub async fn sftp_read_file(this: Instance<Self>, path: String) -> Result<Vec<u8>, JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_read_file(&path).await.map_err(Into::into)
    }

    /// Reads an entire remote file as UTF-8 text over SFTP.
    pub async fn sftp_read_text(this: Instance<Self>, path: String) -> Result<String, JsError> {
        let session = this.with(|s| s.inner.clone());
        let bytes = session.sftp_read_file(&path).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Writes raw bytes to a remote file over SFTP.
    pub async fn sftp_write_file(this: Instance<Self>, path: String, data: Vec<u8>) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session.sftp_write_file(&path, data).await.map_err(Into::into)
    }

    /// Writes UTF-8 text to a remote file over SFTP.
    pub async fn sftp_write_text(this: Instance<Self>, path: String, text: String) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session
            .sftp_write_file(&path, text.into_bytes())
            .await
            .map_err(Into::into)
    }

    /// Uploads a local file to `remotePath` with optional chunked resumption.
    ///
    /// Requires `capabilities.fs.read` for `localPath`.
    pub async fn upload_file(
        this: Instance<Self>,
        local_path: String,
        remote_path: String,
        options: Option<TransferOptions>,
        sys: System,
    ) -> Result<TransferResult, JsError> {
        let resolved = authorize_file_access(&sys, &local_path, false, "uploadFile")?;
        let session = this.with(|s| s.inner.clone());
        session
            .upload_file(resolved, &remote_path, options.unwrap_or_default())
            .await
            .map_err(Into::into)
    }

    /// Downloads `remotePath` to `localPath` with optional chunked resumption.
    ///
    /// Requires `capabilities.fs.write` for `localPath`.
    pub async fn download_file(
        this: Instance<Self>,
        remote_path: String,
        local_path: String,
        options: Option<TransferOptions>,
        sys: System,
    ) -> Result<TransferResult, JsError> {
        let resolved = authorize_file_access(&sys, &local_path, true, "downloadFile")?;
        let session = this.with(|s| s.inner.clone());
        session
            .download_file(&remote_path, resolved, options.unwrap_or_default())
            .await
            .map_err(Into::into)
    }

    /// Starts a local TCP port forward (`-L`) from `bindHost:bindPort` to `targetHost:targetPort`.
    ///
    /// Requires `capabilities.network.sockets` for both the local bind endpoint and target endpoint.
    pub async fn forward_local(
        this: Instance<Self>,
        bind_host: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
        sys: System,
    ) -> Result<PortForwardHandle, JsError> {
        authorize_network_access(&sys, &bind_host, bind_port, "forwardLocal")?;
        authorize_network_access(&sys, &target_host, target_port, "forwardLocal")?;
        let session = this.with(|s| s.inner.clone());
        let handle = session
            .forward_local(&bind_host, bind_port, &target_host, target_port)
            .await?;
        Ok(PortForwardHandle::from_core(handle))
    }

    /// Requests a remote port forward (`-R`) from `remoteBindHost:remoteBindPort` to
    /// `localTargetHost:localTargetPort`.
    ///
    /// Requires `capabilities.network.sockets` for both the remote bind and local target endpoints.
    pub async fn forward_remote(
        this: Instance<Self>,
        remote_bind_host: String,
        remote_bind_port: u16,
        local_target_host: String,
        local_target_port: u16,
        sys: System,
    ) -> Result<PortForwardHandle, JsError> {
        authorize_network_access(&sys, &remote_bind_host, remote_bind_port, "forwardRemote")?;
        authorize_network_access(&sys, &local_target_host, local_target_port, "forwardRemote")?;
        let session = this.with(|s| s.inner.clone());
        let handle = session
            .forward_remote(&remote_bind_host, remote_bind_port, &local_target_host, local_target_port)
            .await?;
        Ok(PortForwardHandle::from_core(handle))
    }

    /// Starts a dynamic RFC 1928 SOCKS5 proxy (`-D`) on `bindHost:bindPort`.
    ///
    /// Requires `capabilities.network.sockets` for `bindHost:bindPort` as well as each target
    /// endpoint requested by SOCKS5 clients.
    pub async fn forward_socks5(
        this: Instance<Self>,
        bind_host: String,
        bind_port: u16,
        sys: System,
    ) -> Result<PortForwardHandle, JsError> {
        authorize_network_access(&sys, &bind_host, bind_port, "forwardSocks5")?;
        let access = Arc::clone(&sys.access);
        let authorizer: libsshc::Socks5Authorizer = Arc::new(move |host, port| {
            let clean = host.trim();
            !clean.is_empty() && access.allows_socket(clean, port)
        });
        let session = this.with(|s| s.inner.clone());
        let handle = session
            .forward_socks5_with_authorizer(&bind_host, bind_port, authorizer)
            .await?;
        Ok(PortForwardHandle::from_core(handle))
    }

    /// Disconnects this SSH session cleanly (idempotent).
    pub async fn disconnect(this: Instance<Self>) -> Result<(), JsError> {
        let session = this.with(|s| s.inner.clone());
        session.disconnect().await.map_err(Into::into)
    }
}
