//! Pure-Rust integration tests for `libsshc` against real in-process `russh` SSHv2 + `russh-sftp`
//! servers (zero mocks).

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use libsshc::{
    ExecOptions, HostKeyPolicy, HostKeyStatus, JumpHostConfig, KnownHostsStore, SftpFileKind, ShellEventKind,
    ShellOptions, SshAuthConfig, SshConfig, SshConnectOptions, SshError, SshSession, TransferOptions,
    TransferProgress, fingerprint_sha256_from_base64, parse_proxy_jump_spec,
};
use russh::keys::PublicKeyBase64;
use russh::keys::ssh_key::rand_core::OsRng;
use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};
use russh::server::{self, Auth, Handler, Msg, Response, Server, Session};
use russh::{Channel, ChannelId, CryptoVec, Pty};
use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle as SftpHandlePkt, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use sha1::Sha1;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

// ---------------------------------------------------------------------------
// Real filesystem-backed SFTP server handler (zero mocks)
// ---------------------------------------------------------------------------

struct RealFsSftpHandler {
    root: PathBuf,
    next_handle: u64,
    open_files: HashMap<SftpHandle, File>,
    open_dirs: HashMap<SftpHandle, Vec<(String, FileAttributes)>>,
}

impl RealFsSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn resolve(&self, raw: &str) -> PathBuf {
        let trimmed = raw.trim_start_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            self.root.clone()
        } else {
            self.root.join(trimmed)
        }
    }

    fn alloc_handle(&mut self, prefix: &str) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle += 1;
        format!("{prefix}-{id}").into()
    }
}

fn std_meta_to_attrs(meta: &fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.size = Some(meta.len());
    let mode = if meta.is_dir() {
        0o040755
    } else if meta.file_type().is_symlink() {
        0o120777
    } else {
        0o100644
    };
    attrs.permissions = Some(mode);
    attrs
}

impl russh_sftp::server::Handler for RealFsSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version {
            version: version.min(3),
            extensions: HashMap::new(),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<SftpHandlePkt, Self::Error> {
        let path = self.resolve(&filename);
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ));
        opts.write(pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::APPEND));
        opts.create(pflags.contains(OpenFlags::CREATE));
        opts.truncate(pflags.contains(OpenFlags::TRUNCATE));
        opts.append(pflags.contains(OpenFlags::APPEND));

        let file = opts.open(&path).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        })?;
        let handle = self.alloc_handle("f");
        self.open_files.insert(handle.clone(), file);
        Ok(SftpHandlePkt { id, handle })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let file = self.open_files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let mut buf = vec![0u8; len as usize];
        let n = file.read(&mut buf).map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let file = self.open_files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        file.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let target = self.resolve(&path);
        let meta = fs::metadata(&target).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::Failure,
        })?;
        Ok(Attrs {
            id,
            attrs: std_meta_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let target = self.resolve(&path);
        let meta = fs::symlink_metadata(&target).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::Failure,
        })?;
        Ok(Attrs {
            id,
            attrs: std_meta_to_attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let file = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
        Ok(Attrs {
            id,
            attrs: std_meta_to_attrs(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<SftpHandlePkt, Self::Error> {
        let target = self.resolve(&path);
        let mut entries = Vec::new();
        for item in fs::read_dir(&target).map_err(|_| StatusCode::NoSuchFile)? {
            let entry = item.map_err(|_| StatusCode::Failure)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().map_err(|_| StatusCode::Failure)?;
            entries.push((name, std_meta_to_attrs(&meta)));
        }
        let handle = self.alloc_handle("d");
        self.open_dirs.insert(handle.clone(), entries);
        Ok(SftpHandlePkt { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let entries = self.open_dirs.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if entries.is_empty() {
            return Err(StatusCode::Eof);
        }
        let drained = std::mem::take(entries);
        let files = drained
            .into_iter()
            .map(|(name, attrs)| russh_sftp::protocol::File::new(name, attrs))
            .collect();
        Ok(Name { id, files })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let target = self.resolve(&path);
        fs::create_dir(&target).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let target = self.resolve(&path);
        fs::remove_dir(&target).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let target = self.resolve(&filename);
        fs::remove_file(&target).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let from = self.resolve(&oldpath);
        let to = self.resolve(&newpath);
        fs::rename(from, to).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        })
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let normalized = if path.is_empty() || path == "." {
            "/".to_owned()
        } else if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        };
        Ok(Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy(normalized)],
        })
    }
}

// ---------------------------------------------------------------------------
// Real in-process russh SSHv2 Server (zero mocks)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TestServerState {
    label: String,
    authorized_pubkey: PublicKey,
    sftp_root: PathBuf,
}

struct TestSshServer {
    state: TestServerState,
}

impl Server for TestSshServer {
    type Handler = TestClientSession;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestClientSession {
            state: self.state.clone(),
            channels: HashMap::new(),
            env_vars: HashMap::new(),
            pty_channels: HashMap::new(),
            remote_listeners: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct TestClientSession {
    state: TestServerState,
    channels: HashMap<ChannelId, Channel<Msg>>,
    env_vars: HashMap<String, String>,
    pty_channels: HashMap<ChannelId, (String, u32, u32)>,
    remote_listeners: Arc<Mutex<HashMap<u16, watch::Sender<bool>>>>,
}

impl Handler for TestClientSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "alice" && password == "s3cr3t" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(&mut self, user: &str, public_key: &PublicKey) -> Result<Auth, Self::Error> {
        if (user == "alice" || user == "jump") && public_key == &self.state.authorized_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != "kbduser" {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Keyboard Interactive"),
                instructions: Cow::Borrowed("Enter OTP"),
                prompts: Cow::Borrowed(&[(Cow::Borrowed("Code: "), false)]),
            }),
            Some(mut resp) => {
                let first = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if first == "otp-9999" {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            },
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.channels.insert(channel.id(), channel);
        Ok(true)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.env_vars
            .insert(variable_name.to_owned(), variable_value.to_owned());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_channels
            .insert(channel, (term.to_owned(), col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(entry) = self.pty_channels.get_mut(&channel) {
            entry.1 = col_width;
            entry.2 = row_height;
        }
        let notice = format!("RESIZED:{col_width}x{row_height}\n");
        session.data(channel, CryptoVec::from_slice(notice.as_bytes()))?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let banner = format!("READY:{}\n", self.state.label);
        session.data(channel, CryptoVec::from_slice(banner.as_bytes()))?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channels.contains_key(&channel) {
            let text = String::from_utf8_lossy(data);
            if text.trim() == "exit" {
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else if text.trim() == "exit-eof-first" {
                session.eof(channel)?;
                session.exit_status_request(channel, 7)?;
                session.close(channel)?;
            } else {
                let echoed = format!("ECHO:{text}");
                session.data(channel, CryptoVec::from_slice(echoed.as_bytes()))?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        session.channel_success(channel)?;

        if let Some(rest) = cmd.strip_prefix("echo ") {
            let out = format!("{rest}\n");
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd == "whoami-server" {
            let out = format!("{}\n", self.state.label);
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd == "fail-stderr" {
            session.extended_data(channel, 1, CryptoVec::from_slice(b"boom stderr\n"))?;
            session.exit_status_request(channel, 42)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if let Some(var) = cmd.strip_prefix("printenv ") {
            let val = self.env_vars.get(var).cloned().unwrap_or_default();
            let out = format!("{val}\n");
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if cmd == "sleep-long" {
            let handle = session.handle();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = handle.data(channel, CryptoVec::from_slice(b"late\n")).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
        } else {
            session.extended_data(channel, 1, CryptoVec::from_slice(b"unknown command\n"))?;
            session.exit_status_request(channel, 127)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(channel) = self.channels.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            let handler = RealFsSftpHandler::new(self.state.sftp_root.clone());
            russh_sftp::server::run(channel.into_stream(), handler).await;
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        let Ok(mut tcp) = TcpStream::connect((host_to_connect, port)).await else {
            return Ok(false);
        };
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
        });
        Ok(true)
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let bind_host = if address.is_empty() { "127.0.0.1" } else { address };
        let requested_port = u16::try_from(*port).unwrap_or(0);
        let Ok(listener) = TcpListener::bind((bind_host, requested_port)).await else {
            return Ok(false);
        };
        let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        if *port == 0 {
            *port = u32::from(actual_port);
        }

        let (stop_tx, mut stop_rx) = watch::channel(false);
        if let Ok(mut map) = self.remote_listeners.lock() {
            map.insert(actual_port, stop_tx);
        }
        let handle = session.handle();
        let addr_owned = bind_host.to_owned();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut tcp, peer)) => {
                                let h = handle.clone();
                                let a = addr_owned.clone();
                                tokio::spawn(async move {
                                    if let Ok(channel) = h
                                        .channel_open_forwarded_tcpip(
                                            a,
                                            u32::from(actual_port),
                                            peer.ip().to_string(),
                                            u32::from(peer.port()),
                                        )
                                        .await
                                    {
                                        let mut ssh_stream = channel.into_stream();
                                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let p = u16::try_from(port).unwrap_or(0);
        if let Ok(mut map) = self.remote_listeners.lock()
            && let Some(tx) = map.remove(&p)
        {
            let _ = tx.send(true);
            return Ok(true);
        }
        Ok(false)
    }
}

struct RunningTestServer {
    port: u16,
    host_public_key: PublicKey,
    _sftp_dir: TempDir,
    _task: tokio::task::JoinHandle<()>,
}

async fn start_test_ssh_server(label: &str, client_pubkey: PublicKey) -> RunningTestServer {
    let host_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen host key");
    let host_public_key = host_key.public_key().clone();
    let sftp_dir = TempDir::new().expect("create sftp root");

    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..server::Config::default()
    });

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind ssh test server");
    let port = listener.local_addr().expect("local addr").port();

    let mut srv = TestSshServer {
        state: TestServerState {
            label: label.to_owned(),
            authorized_pubkey: client_pubkey,
            sftp_root: sftp_dir.path().to_path_buf(),
        },
    };

    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });

    RunningTestServer {
        port,
        host_public_key,
        _sftp_dir: sftp_dir,
        _task: task,
    }
}

async fn start_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo server");
    let port = listener.local_addr().expect("echo addr").port();
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        }
    });
    (port, task)
}

fn generate_ed25519_client_key() -> (PrivateKey, String) {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen client key");
    let pem = key
        .to_openssh(LineEnding::LF)
        .expect("serialize openssh key")
        .to_string();
    (key, pem)
}

fn basic_connect_opts(port: u16, username: &str, auth: SshAuthConfig) -> SshConnectOptions {
    SshConnectOptions {
        host: "127.0.0.1".to_owned(),
        port: Some(port),
        username: username.to_owned(),
        auth,
        host_key_policy: Some(HostKeyPolicy::Insecure),
        known_hosts_path: None,
        connect_timeout_ms: Some(5_000),
        keepalive_interval_secs: None,
        keepalive_max: None,
        jump_hosts: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_key_password_kbd_interactive_and_known_hosts_verification() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let srv = start_test_ssh_server("primary", client_key.public_key().clone()).await;
    let tmp = TempDir::new().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let key_file = tmp.path().join("id_ed25519");
    fs::write(&key_file, &client_pem).expect("write key file");

    let expected_b64 = srv.host_public_key.public_key_base64();
    let expected_fp = fingerprint_sha256_from_base64(&expected_b64).expect("fp");

    // 1. Strict policy rejects unknown host
    let mut strict_opts =
        basic_connect_opts(srv.port, "alice", SshAuthConfig::private_key_pem(client_pem.clone(), None));
    strict_opts.host_key_policy = Some(HostKeyPolicy::Strict);
    strict_opts.known_hosts_path = Some(kh_path.to_string_lossy().into_owned());
    let err = SshSession::connect(strict_opts.clone())
        .await
        .expect_err("strict must reject unknown host");
    assert!(matches!(err, SshError::HostKeyRejected { .. }), "got {err:?}");

    // 2. AcceptNew accepts unknown host and writes known_hosts entry
    let mut accept_opts = strict_opts.clone();
    accept_opts.host_key_policy = Some(HostKeyPolicy::AcceptNew);
    let session = SshSession::connect(accept_opts)
        .await
        .expect("acceptNew connects");
    assert_eq!(session.info().host_key.status, HostKeyStatus::Added);
    assert_eq!(session.info().host_key.fingerprint_sha256, expected_fp);
    session.disconnect().await.expect("disconnect");

    // 3. Subsequent Strict connection succeeds using recorded known_hosts + key file auth
    let mut file_key_opts = strict_opts.clone();
    file_key_opts.auth = SshAuthConfig::private_key_file(key_file.to_string_lossy(), None);
    let session2 = SshSession::connect(file_key_opts)
        .await
        .expect("strict matches known host");
    assert_eq!(session2.info().host_key.status, HostKeyStatus::Matched);
    session2.disconnect().await.expect("disconnect");

    // 4. Password auth succeeds
    let pw_session =
        SshSession::connect(basic_connect_opts(srv.port, "alice", SshAuthConfig::password("s3cr3t")))
            .await
            .expect("password auth succeeds");
    assert!(pw_session.is_connected());
    pw_session.disconnect().await.expect("disconnect");

    // 5. Password -> keyboard-interactive automatic fallback succeeds for kbduser
    let kbd_session =
        SshSession::connect(basic_connect_opts(srv.port, "kbduser", SshAuthConfig::password("otp-9999")))
            .await
            .expect("keyboard-interactive fallback succeeds");
    kbd_session.disconnect().await.expect("disconnect");

    // 6. Tampered known_hosts entry triggers mismatch rejection even under AcceptNew
    let other_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen other key");
    let tampered_line = format!(
        "[127.0.0.1]:{} {} {}\n",
        srv.port,
        other_key.public_key().algorithm().as_str(),
        other_key.public_key().public_key_base64()
    );
    fs::write(&kh_path, tampered_line).expect("tamper known_hosts");
    let mut mismatch_opts = strict_opts;
    mismatch_opts.host_key_policy = Some(HostKeyPolicy::AcceptNew);
    let mismatch_err = SshSession::connect(mismatch_opts)
        .await
        .expect_err("acceptNew must reject mismatched key");
    assert!(matches!(mismatch_err, SshError::HostKeyRejected { .. }), "got {mismatch_err:?}");
}

#[tokio::test]
async fn exec_commands_env_stderr_timeout_and_interactive_pty_resize() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let srv = start_test_ssh_server("exec-pty-node", client_key.public_key().clone()).await;

    let session = SshSession::connect(basic_connect_opts(
        srv.port,
        "alice",
        SshAuthConfig::private_key_pem(client_pem, None),
    ))
    .await
    .expect("connect");

    // Standard exec
    let res = session
        .exec("echo hello-libsshc", ExecOptions::default())
        .await
        .expect("exec echo");
    assert_eq!(res.stdout, "hello-libsshc\n");
    assert_eq!(res.stderr, "");
    assert_eq!(res.exit_code, Some(0));
    assert!(!res.timed_out);

    // Stderr + non-zero exit code
    let err_res = session
        .exec("fail-stderr", ExecOptions::default())
        .await
        .expect("exec fail-stderr");
    assert_eq!(err_res.stderr, "boom stderr\n");
    assert_eq!(err_res.exit_code, Some(42));

    // Env variable propagation
    let env_res = session
        .exec(
            "printenv NSH_TEST_KEY",
            ExecOptions {
                env: Some(vec![libsshc::EnvVar {
                    name: "NSH_TEST_KEY".to_owned(),
                    value: "rust-ssh-ok".to_owned(),
                }]),
                ..ExecOptions::default()
            },
        )
        .await
        .expect("exec env");
    assert_eq!(env_res.stdout, "rust-ssh-ok\n");

    // Exec timeout
    let timeout_res = session
        .exec(
            "sleep-long",
            ExecOptions {
                timeout_ms: Some(150),
                ..ExecOptions::default()
            },
        )
        .await
        .expect("exec timeout returns result");
    assert!(timeout_res.timed_out);

    // Interactive PTY shell + resize + write + read + close
    let shell = session
        .open_shell(ShellOptions {
            term: Some("xterm-256color".to_owned()),
            cols: Some(100),
            rows: Some(30),
            env: None,
        })
        .await
        .expect("open_shell");
    assert!(shell.is_open());

    let banner = shell
        .read_event(Some(2_000))
        .await
        .expect("read banner")
        .expect("banner event");
    assert_eq!(banner.kind, ShellEventKind::Stdout);
    assert!(banner.data.contains("READY:exec-pty-node"));

    shell.resize(132, 42).await.expect("resize pty");
    let resized = shell
        .read_event(Some(2_000))
        .await
        .expect("read resize")
        .expect("resize event");
    assert!(resized.data.contains("RESIZED:132x42"));

    shell.write(b"ping-pty\n").await.expect("write pty");
    let echoed = shell
        .read_event(Some(2_000))
        .await
        .expect("read echo")
        .expect("echo event");
    assert!(echoed.data.contains("ECHO:ping-pty"));

    shell.close().await.expect("close shell");
    assert!(!shell.is_open());
    session.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn sftp_crud_and_resumable_chunked_upload_download() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let srv = start_test_ssh_server("sftp-node", client_key.public_key().clone()).await;

    let session = SshSession::connect(basic_connect_opts(
        srv.port,
        "alice",
        SshAuthConfig::private_key_pem(client_pem, None),
    ))
    .await
    .expect("connect");

    // SFTP CRUD
    session.sftp_mkdir("/work").await.expect("mkdir");
    session
        .sftp_write_file("/work/hello.txt", b"hello pure-rust sftp".to_vec())
        .await
        .expect("write file");

    let stat = session.sftp_stat("/work/hello.txt").await.expect("stat");
    assert_eq!(stat.kind, SftpFileKind::File);
    assert_eq!(stat.size, 20);

    let data = session.sftp_read_file("/work/hello.txt").await.expect("read");
    assert_eq!(data, b"hello pure-rust sftp");

    session
        .sftp_rename("/work/hello.txt", "/work/renamed.txt")
        .await
        .expect("rename");

    let entries = session.sftp_list_dir("/work").await.expect("list_dir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "renamed.txt");

    session
        .sftp_remove("/work/renamed.txt")
        .await
        .expect("remove file");
    assert!(session.sftp_list_dir("/work").await.expect("list").is_empty());

    // Resumable upload (200 KiB payload, pre-seeded 64 KiB on remote)
    let local_dir = TempDir::new().expect("local dir");
    let total_len = 200 * 1024usize;
    let payload: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let src_file = local_dir.path().join("payload.bin");
    fs::write(&src_file, &payload).expect("write src");

    let partial_up = 64 * 1024usize;
    session
        .sftp_write_file("/work/payload.bin", payload[..partial_up].to_vec())
        .await
        .expect("seed partial remote");

    let progress_events = Arc::new(Mutex::new(Vec::<TransferProgress>::new()));
    let progress_cb_ref = Arc::clone(&progress_events);
    let up_res = session
        .upload_file_with_progress(
            &src_file,
            "/work/payload.bin",
            TransferOptions {
                resume: Some(true),
                chunk_size: Some(16 * 1024),
            },
            move |p| {
                progress_cb_ref.lock().expect("lock").push(p);
            },
        )
        .await
        .expect("resumable upload");

    assert_eq!(up_res.resumed_from, partial_up as u64);
    assert_eq!(up_res.bytes_transferred, (total_len - partial_up) as u64);
    assert_eq!(up_res.total_bytes, total_len as u64);
    assert!(!progress_events.lock().expect("lock").is_empty());

    let remote_after = session
        .sftp_read_file("/work/payload.bin")
        .await
        .expect("read uploaded");
    assert_eq!(remote_after, payload);

    // Resumable download (pre-seeded 48 KiB locally)
    let dst_file = local_dir.path().join("downloaded.bin");
    let partial_down = 48 * 1024usize;
    fs::write(&dst_file, &payload[..partial_down]).expect("seed partial local");

    let down_res = session
        .download_file(
            "/work/payload.bin",
            &dst_file,
            TransferOptions {
                resume: Some(true),
                chunk_size: Some(16 * 1024),
            },
        )
        .await
        .expect("resumable download");

    assert_eq!(down_res.resumed_from, partial_down as u64);
    assert_eq!(down_res.bytes_transferred, (total_len - partial_down) as u64);
    assert_eq!(down_res.total_bytes, total_len as u64);

    let downloaded = fs::read(&dst_file).expect("read downloaded");
    assert_eq!(downloaded, payload);

    session.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn port_forwarding_local_remote_socks5_and_proxy_jump() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let bastion = start_test_ssh_server("bastion", client_key.public_key().clone()).await;
    let target = start_test_ssh_server("inner-target", client_key.public_key().clone()).await;
    let (echo_port, _echo_task) = start_echo_server().await;

    let session = SshSession::connect(basic_connect_opts(
        bastion.port,
        "alice",
        SshAuthConfig::private_key_pem(client_pem.clone(), None),
    ))
    .await
    .expect("connect bastion");

    // 1. Local port forward (-L)
    let local_fwd = session
        .forward_local("127.0.0.1", 0, "127.0.0.1", echo_port)
        .await
        .expect("forward_local");
    assert!(local_fwd.is_active());
    {
        let mut stream = TcpStream::connect(("127.0.0.1", local_fwd.bind_port()))
            .await
            .expect("connect local forward");
        stream.write_all(b"local-tunnel-msg").await.expect("write");
        let mut reply = [0u8; 16];
        stream.read_exact(&mut reply).await.expect("read echo");
        assert_eq!(&reply, b"local-tunnel-msg");
    }
    local_fwd.stop().await.expect("stop local forward");
    assert!(!local_fwd.is_active());

    // 2. Dynamic SOCKS5 proxy (-D) with IPv4 and domain CONNECT
    let socks_fwd = session
        .forward_socks5("127.0.0.1", 0)
        .await
        .expect("forward_socks5");
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks_fwd.bind_port()))
            .await
            .expect("connect socks5");
        // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        s.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
        let mut sel = [0u8; 2];
        s.read_exact(&mut sel).await.expect("method selection");
        assert_eq!(sel, [0x05, 0x00]);

        // CONNECT to 127.0.0.1:echo_port (ATYP=0x01 IPv4)
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).await.expect("connect req");
        let mut resp = [0u8; 10];
        s.read_exact(&mut resp).await.expect("connect resp");
        assert_eq!(resp[0], 0x05);
        assert_eq!(resp[1], 0x00);

        s.write_all(b"socks5-payload!").await.expect("write");
        let mut echoed = [0u8; 15];
        s.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(&echoed, b"socks5-payload!");
    }
    socks_fwd.stop().await.expect("stop socks5");

    // 3. Remote port forward (-R)
    let remote_fwd = session
        .forward_remote("127.0.0.1", 0, "127.0.0.1", echo_port)
        .await
        .expect("forward_remote");
    assert!(remote_fwd.bind_port() > 0);
    {
        let mut s = TcpStream::connect(("127.0.0.1", remote_fwd.bind_port()))
            .await
            .expect("connect remote forward");
        s.write_all(b"reverse-tunnel").await.expect("write");
        let mut echoed = [0u8; 14];
        s.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(&echoed, b"reverse-tunnel");
    }
    remote_fwd.stop().await.expect("stop remote forward");

    session.disconnect().await.expect("disconnect bastion");

    // 4. Multi-hop ProxyJump chaining (client -> bastion -> inner-target)
    let jump_opts = SshConnectOptions {
        host: "127.0.0.1".to_owned(),
        port: Some(target.port),
        username: "alice".to_owned(),
        auth: SshAuthConfig::private_key_pem(client_pem.clone(), None),
        host_key_policy: Some(HostKeyPolicy::Insecure),
        known_hosts_path: None,
        connect_timeout_ms: Some(5_000),
        keepalive_interval_secs: None,
        keepalive_max: None,
        jump_hosts: Some(vec![JumpHostConfig {
            host: "127.0.0.1".to_owned(),
            port: Some(bastion.port),
            username: "jump".to_owned(),
            auth: SshAuthConfig::private_key_pem(client_pem, None),
            host_key_policy: Some(HostKeyPolicy::Insecure),
            known_hosts_path: None,
            connect_timeout_ms: Some(5_000),
        }]),
    };

    let jumped = SshSession::connect(jump_opts).await.expect("proxyjump connect");
    assert_eq!(jumped.info().jump_count, 1);
    let who = jumped
        .exec("whoami-server", ExecOptions::default())
        .await
        .expect("exec over proxyjump");
    assert_eq!(who.stdout.trim(), "inner-target");
    jumped.disconnect().await.expect("disconnect jumped");
}

#[test]
fn ssh_config_resolution_and_hashed_known_hosts() {
    let config_text = r#"
# Production cluster rules
Host web-prod
    HostName 10.20.30.40
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_prod
    ProxyJump ops@bastion.internal:2200,relay.internal
    ForwardAgent yes
    ServerAliveInterval 30
    ConnectTimeout 10

Host *.prod.internal !db.prod.internal
    HostName %h.corp.example
    User sre
    Port 2202
    IdentityFile /etc/ssh/sre_key

Host *
    User fallback
    Port 22
    IdentityFile /etc/ssh/default_key
"#;

    let cfg = SshConfig::parse(config_text);
    let web = cfg.resolve("web-prod");
    assert_eq!(web.host_name, "10.20.30.40");
    assert_eq!(web.user.as_deref(), Some("deploy"));
    assert_eq!(web.port, 2222);
    assert!(web.forward_agent);
    assert_eq!(web.server_alive_interval, Some(30));
    assert_eq!(web.connect_timeout, Some(10));
    assert_eq!(web.identity_files.len(), 2);
    assert!(web.identity_files[0].ends_with(".ssh/id_prod"));
    assert_eq!(web.identity_files[1], "/etc/ssh/default_key");

    let hops = parse_proxy_jump_spec(web.proxy_jump.as_deref().unwrap()).expect("parse jump");
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].user.as_deref(), Some("ops"));
    assert_eq!(hops[0].host, "bastion.internal");
    assert_eq!(hops[0].port, 2200);
    assert_eq!(hops[1].user, None);
    assert_eq!(hops[1].host, "relay.internal");
    assert_eq!(hops[1].port, 22);

    let api = cfg.resolve("api.prod.internal");
    assert_eq!(api.host_name, "api.prod.internal.corp.example");
    assert_eq!(api.user.as_deref(), Some("sre"));
    assert_eq!(api.port, 2202);

    // Negated pattern !db.prod.internal skips *.prod.internal block
    let db = cfg.resolve("db.prod.internal");
    assert_eq!(db.host_name, "db.prod.internal");
    assert_eq!(db.user.as_deref(), Some("fallback"));
    assert_eq!(db.port, 22);

    // Verify OpenSSH |1|salt|hash| HMAC-SHA1 hashed known_hosts matching
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen key");
    let key_b64 = key.public_key().public_key_base64();
    let salt = b"0123456789abcdef0123";
    let mut mac = <Hmac<Sha1>>::new_from_slice(salt).expect("hmac");
    mac.update(b"[10.0.0.5]:2222");
    let digest = mac.finalize().into_bytes();
    let hashed_entry = format!(
        "|1|{}|{} ssh-ed25519 {}\n",
        STANDARD.encode(salt),
        STANDARD.encode(digest),
        key_b64
    );
    let store = KnownHostsStore::parse(&hashed_entry);
    assert_eq!(store.entries().len(), 1);
    assert_eq!(store.check("10.0.0.5", 2222, "ssh-ed25519", &key_b64), HostKeyStatus::Matched);
    assert_eq!(store.check("10.0.0.5", 22, "ssh-ed25519", &key_b64), HostKeyStatus::Unknown);
    let _ = Path::new(&store.entries()[0].fingerprint_sha256);
}

#[test]
fn regression_config_tokens_proxy_jump_and_known_hosts_hardening() {
    // Unconfigured HostName must NOT expand %p/%h/%r in raw IPv6 zone alias.
    let cfg = SshConfig::parse("Host *\n  Port 2222\n  User ops\n");
    let link_local = cfg.resolve("fe80::1%ppp0");
    assert_eq!(link_local.host_name, "fe80::1%ppp0");

    // ProxyJump rejects empty hosts and port 0.
    for bad in ["[]:22", "[]", ":2222", "user@:2222", "bastion:0", "[::1]:0"] {
        assert!(parse_proxy_jump_spec(bad).is_err(), "expected ProxyJump '{bad}' to be rejected");
    }

    // Uppercase hostname must still match lowercase |1| HMAC-SHA1 hashed known_hosts entry.
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen key");
    let key_b64 = key.public_key().public_key_base64();
    let salt = b"0123456789abcdef0123";
    let mut mac = <Hmac<Sha1>>::new_from_slice(salt).expect("hmac");
    mac.update(b"host.example");
    let digest = mac.finalize().into_bytes();
    let hashed_entry = format!(
        "|1|{}|{} ssh-ed25519 {}\n",
        STANDARD.encode(salt),
        STANDARD.encode(digest),
        key_b64
    );
    let store = KnownHostsStore::parse(&hashed_entry);
    assert_eq!(store.check("HOST.EXAMPLE", 22, "ssh-ed25519", &key_b64), HostKeyStatus::Matched);

    // @revoked * must revoke matching key on non-22 ports as well.
    let revoked_store = KnownHostsStore::parse(&format!("@revoked * ssh-ed25519 {key_b64}\n"));
    assert_eq!(
        revoked_store.check("10.0.0.5", 2222, "ssh-ed25519", &key_b64),
        HostKeyStatus::Revoked
    );

    // Concurrent AcceptNew with two conflicting keys must accept only one and reject the other.
    let tmp = TempDir::new().expect("tempdir");
    let kh_path = tmp.path().join("known_hosts");
    let key_a = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .expect("gen key a")
        .public_key()
        .public_key_base64();
    let key_b = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .expect("gen key b")
        .public_key()
        .public_key_base64();

    let p1 = kh_path.clone();
    let p2 = kh_path.clone();
    let t1 = std::thread::spawn(move || {
        libsshc::verify_host_key(
            "race.example",
            22,
            "ssh-ed25519",
            &key_a,
            HostKeyPolicy::AcceptNew,
            Some(&p1),
        )
    });
    let t2 = std::thread::spawn(move || {
        libsshc::verify_host_key(
            "race.example",
            22,
            "ssh-ed25519",
            &key_b,
            HostKeyPolicy::AcceptNew,
            Some(&p2),
        )
    });
    let r1 = t1.join().expect("join t1");
    let r2 = t2.join().expect("join t2");
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "exactly one concurrent AcceptNew with conflicting keys must succeed: r1={r1:?}, r2={r2:?}"
    );
    let stored = KnownHostsStore::load(&kh_path).expect("load kh");
    assert_eq!(stored.entries().len(), 1);
}

#[tokio::test]
async fn regression_sftp_empty_file_resume_and_symlink_dir_remove() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let srv = start_test_ssh_server("sftp-regression", client_key.public_key().clone()).await;
    let session = SshSession::connect(basic_connect_opts(
        srv.port,
        "alice",
        SshAuthConfig::private_key_pem(client_pem, None),
    ))
    .await
    .expect("connect");

    let local_dir = TempDir::new().expect("local dir");
    let empty_src = local_dir.path().join("empty.bin");
    fs::write(&empty_src, b"").expect("write empty");

    // Empty upload with resume=true must still create missing remote file.
    let up = session
        .upload_file(
            &empty_src,
            "/empty_uploaded.bin",
            TransferOptions {
                resume: Some(true),
                chunk_size: None,
            },
        )
        .await
        .expect("upload empty");
    assert_eq!(up.total_bytes, 0);
    let stat = session
        .sftp_stat("/empty_uploaded.bin")
        .await
        .expect("empty remote file must exist");
    assert_eq!(stat.size, 0);

    // Empty download with resume=true must create missing local file AND truncate stale larger file.
    let empty_dst = local_dir.path().join("empty_downloaded.bin");
    session
        .download_file(
            "/empty_uploaded.bin",
            &empty_dst,
            TransferOptions {
                resume: Some(true),
                chunk_size: None,
            },
        )
        .await
        .expect("download empty");
    assert!(empty_dst.exists());
    assert_eq!(fs::read(&empty_dst).expect("read").len(), 0);

    fs::write(&empty_dst, b"stale-bytes").expect("seed stale");
    session
        .download_file(
            "/empty_uploaded.bin",
            &empty_dst,
            TransferOptions {
                resume: Some(true),
                chunk_size: None,
            },
        )
        .await
        .expect("download empty truncates stale");
    assert_eq!(fs::read(&empty_dst).expect("read truncated").len(), 0);

    // Removing a symlink to a directory must unlink the symlink, not fail with RMDIR.
    #[cfg(unix)]
    {
        session.sftp_mkdir("/real_dir").await.expect("mkdir real_dir");
        std::os::unix::fs::symlink(
            srv._sftp_dir.path().join("real_dir"),
            srv._sftp_dir.path().join("link_to_dir"),
        )
        .expect("create symlink");
        session
            .sftp_remove("/link_to_dir")
            .await
            .expect("sftp_remove must unlink symlink to dir");
        assert!(!srv._sftp_dir.path().join("link_to_dir").exists());
        assert!(srv._sftp_dir.path().join("real_dir").is_dir());
    }

    session.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn regression_socks5_authorizer_remote_dedup_and_pty_eof_exit_status() {
    let (client_key, client_pem) = generate_ed25519_client_key();
    let srv = start_test_ssh_server("fwd-pty-reg", client_key.public_key().clone()).await;
    let (echo_port, _echo_task) = start_echo_server().await;

    let session = SshSession::connect(basic_connect_opts(
        srv.port,
        "alice",
        SshAuthConfig::private_key_pem(client_pem, None),
    ))
    .await
    .expect("connect");

    // 1. SOCKS5 authorizer rejects disallowed target with RFC 1928 0x02 and allows permitted target.
    let auth: libsshc::Socks5Authorizer =
        Arc::new(move |host, port| host == "127.0.0.1" && port == echo_port);
    let socks = session
        .forward_socks5_with_authorizer("127.0.0.1", 0, auth)
        .await
        .expect("socks5 with auth");
    {
        let mut s = TcpStream::connect(("127.0.0.1", socks.bind_port()))
            .await
            .expect("connect socks5");
        s.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
        let mut sel = [0u8; 2];
        s.read_exact(&mut sel).await.expect("sel");
        assert_eq!(sel, [0x05, 0x00]);
        // Disallowed destination: 127.0.0.1:(echo_port + 1)
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.wrapping_add(1).to_be_bytes());
        s.write_all(&req).await.expect("req");
        let mut resp = [0u8; 10];
        s.read_exact(&mut resp).await.expect("resp");
        assert_eq!(resp[1], 0x02, "disallowed target must return RFC 1928 status 0x02");
    }
    socks.stop().await.expect("stop socks");

    // 2. Duplicate fixed-port remote forward must be rejected without breaking the existing forward.
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("probe");
    let fixed_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let first_fwd = session
        .forward_remote("127.0.0.1", fixed_port, "127.0.0.1", echo_port)
        .await
        .expect("first remote forward");
    let dup_err = session
        .forward_remote("127.0.0.1", fixed_port, "127.0.0.1", echo_port)
        .await
        .expect_err("duplicate remote forward must fail");
    assert!(matches!(dup_err, SshError::Forward(_)));
    // First forward must still route traffic cleanly.
    {
        let mut s = TcpStream::connect(("127.0.0.1", first_fwd.bind_port()))
            .await
            .expect("connect first fwd");
        s.write_all(b"still-works").await.expect("write");
        let mut buf = [0u8; 11];
        s.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"still-works");
    }
    first_fwd.stop().await.expect("stop first fwd");

    // 3. PTY EOF before ExitStatus still delivers Exit(7) before Eof, and concurrent read_event/poll_events do not hang.
    let shell = session
        .open_shell(ShellOptions::default())
        .await
        .expect("open_shell");
    let _banner = shell
        .read_event(Some(2_000))
        .await
        .expect("read banner")
        .expect("banner");

    let shell_bg = shell.clone();
    let waiter = tokio::spawn(async move { shell_bg.read_event(None).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    // Concurrent timed read and non-blocking poll must return promptly while `waiter` holds lock.
    let timed_none = shell.read_event(Some(50)).await.expect("timed read");
    assert!(timed_none.is_none());
    let polled = shell.poll_events().await.expect("poll_events");
    assert!(polled.is_empty());

    shell
        .write(b"exit-eof-first\n")
        .await
        .expect("write exit-eof-first");
    let first_ev = waiter
        .await
        .expect("join waiter")
        .expect("waiter ok")
        .expect("event");
    let second_ev = shell
        .read_event(Some(2_000))
        .await
        .expect("second")
        .expect("second ev");
    assert_eq!(first_ev.kind, ShellEventKind::Exit);
    assert_eq!(first_ev.exit_code, Some(7));
    assert_eq!(second_ev.kind, ShellEventKind::Eof);

    shell.close().await.expect("close shell");
    session.disconnect().await.expect("disconnect");
}
