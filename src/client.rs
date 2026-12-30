//! Pure-Rust SSHv2 client session, multi-hop `ProxyJump` chaining, `exec`, and interactive PTY shell.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client::{self, Config, Handle, Handler, Msg};
use russh::keys::{PublicKeyBase64, ssh_key};
use russh::{Channel, ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, RwLock, mpsc, watch};

use crate::auth::authenticate_handle;
use crate::error::{Result, SshError};
use crate::forward::{
    PortForwardHandle, RemoteForwardMap, Socks5Authorizer, lookup_remote_forward_target, start_local_forward,
    start_remote_forward, start_socks5_forward,
};
use crate::known_hosts::verify_host_key;
use crate::runtime::{run_on_handle, runtime_handle};
use crate::sftp;
use crate::types::{
    ExecOptions, ExecResult, HostKeyInfo, HostKeyPolicy, SessionInfo, SftpDirEntry, SftpStat, ShellEvent,
    ShellEventKind, ShellOptions, SshConnectOptions, TransferOptions, TransferProgress, TransferResult,
};

const DEFAULT_CONNECT_TIMEOUT_MS: u32 = 15_000;
const DEFAULT_SHELL_TERM: &str = "xterm-256color";
const DEFAULT_SHELL_COLS: u32 = 80;
const DEFAULT_SHELL_ROWS: u32 = 24;
const SHELL_EVENT_QUEUE_CAPACITY: usize = 1024;
const MAX_EARLY_SHELL_BYTES: usize = 1024 * 1024;
const CHANNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
const CLOSE_BUDGET: Duration = Duration::from_millis(500);
const DISCONNECT_BUDGET: Duration = Duration::from_secs(2);

async fn wait_signal(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Internal `russh::client::Handler` implementing pure-Rust `known_hosts` verification and
/// remote port forwarding (`-R`) dispatch.
pub(crate) struct SshClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    known_hosts_path: Option<PathBuf>,
    verified_key: Arc<Mutex<Option<HostKeyInfo>>>,
    rejection_error: Arc<Mutex<Option<SshError>>>,
    remote_forwards: RemoteForwardMap,
}

impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &ssh_key::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let algorithm = server_public_key.algorithm().as_str().to_owned();
        let key_base64 = server_public_key.public_key_base64();
        match verify_host_key(
            &self.host,
            self.port,
            &algorithm,
            &key_base64,
            self.policy,
            self.known_hosts_path.as_deref(),
        ) {
            Ok(info) => {
                if let Ok(mut slot) = self.verified_key.lock() {
                    *slot = Some(info);
                }
                Ok(true)
            },
            Err(err) => {
                if let Ok(mut slot) = self.rejection_error.lock() {
                    *slot = Some(err);
                }
                Ok(false)
            },
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Some(port) = u16::try_from(connected_port).ok() else {
            let _ = channel.close().await;
            return Ok(());
        };
        let Some((target_host, target_port)) =
            lookup_remote_forward_target(&self.remote_forwards, connected_address, port)
        else {
            let _ = channel.close().await;
            return Ok(());
        };
        tokio::spawn(async move {
            match TcpStream::connect((target_host.as_str(), target_port)).await {
                Ok(mut tcp) => {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
                },
                Err(_) => {
                    let _ = channel.close().await;
                },
            }
        });
        Ok(())
    }
}

struct SessionState {
    host: String,
    port: u16,
    username: String,
    host_key: HostKeyInfo,
    jump_count: u32,
    handle: Arc<RwLock<Handle<SshClientHandler>>>,
    remote_forwards: RemoteForwardMap,
    sftp: AsyncMutex<Option<Arc<SftpSession>>>,
    /// Retains outer `ProxyJump` sessions for the lifetime of this inner session.
    outer_sessions: Vec<SshSession>,
    runtime: tokio::runtime::Handle,
    disconnect_tx: watch::Sender<bool>,
    disconnect_rx: watch::Receiver<bool>,
    disconnect_lock: AsyncMutex<()>,
    closed: AtomicBool,
    disconnected: AtomicBool,
}

/// Authenticated pure-Rust SSHv2 client session supporting `exec`, interactive PTY shells,
/// SFTP, resumable transfers, port forwarding (`-L`, `-R`, `-D`), and multi-hop `ProxyJump`.
#[derive(Clone)]
pub struct SshSession {
    inner: Arc<SessionState>,
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("host", &self.inner.host)
            .field("port", &self.inner.port)
            .field("username", &self.inner.username)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl SshSession {
    /// Connects and authenticates an SSHv2 session (directly or chained via `options.jump_hosts`).
    pub async fn connect(options: SshConnectOptions) -> Result<Self> {
        let rt = runtime_handle()?;
        run_on_handle(&rt, async move { connect_inner(options).await }).await
    }

    /// Returns metadata about this session and its verified host key.
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            host: self.inner.host.clone(),
            port: self.inner.port,
            username: self.inner.username.clone(),
            host_key: self.inner.host_key.clone(),
            connected: self.is_connected(),
            jump_count: self.inner.jump_count,
        }
    }

    /// Returns `true` if the session has not been explicitly disconnected and its transport is open.
    pub fn is_connected(&self) -> bool {
        if self.inner.closed.load(Ordering::Acquire) {
            return false;
        }
        self.inner
            .handle
            .try_read()
            .map(|guard| !guard.is_closed())
            .unwrap_or(true)
    }

    /// Executes a single command on the remote host, capturing stdout, stderr, exit code, and timeout state.
    pub async fn exec(&self, command: &str, options: ExecOptions) -> Result<ExecResult> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let cmd = command.to_owned();
        run_on_handle(&self.inner.runtime, async move { exec_inner(&state, &cmd, options).await }).await
    }

    /// Opens an interactive PTY shell session (`write`, `resize`, `read`, `poll_events`, `close`).
    pub async fn open_shell(&self, options: ShellOptions) -> Result<SshShell> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let runtime = self.inner.runtime.clone();
        run_on_handle(
            &self.inner.runtime,
            async move { open_shell_inner(&state, runtime, options).await },
        )
        .await
    }

    /// Queries remote metadata for `path` over SFTP.
    pub async fn sftp_stat(&self, path: &str) -> Result<SftpStat> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::stat(&sftp_session, &path).await
        })
        .await
    }

    /// Lists entries in remote directory `path` over SFTP.
    pub async fn sftp_list_dir(&self, path: &str) -> Result<Vec<SftpDirEntry>> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::list_dir(&sftp_session, &path).await
        })
        .await
    }

    /// Creates a remote directory at `path` over SFTP.
    pub async fn sftp_mkdir(&self, path: &str) -> Result<()> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::mkdir(&sftp_session, &path).await
        })
        .await
    }

    /// Removes a remote file or empty directory at `path` over SFTP.
    pub async fn sftp_remove(&self, path: &str) -> Result<()> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::remove(&sftp_session, &path).await
        })
        .await
    }

    /// Renames a remote file or directory from `from` to `to` over SFTP.
    pub async fn sftp_rename(&self, from: &str, to: &str) -> Result<()> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let from = from.to_owned();
        let to = to.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::rename(&sftp_session, &from, &to).await
        })
        .await
    }

    /// Reads an entire remote file at `path` into bytes over SFTP.
    pub async fn sftp_read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::read_file(&sftp_session, &path).await
        })
        .await
    }

    /// Writes `data` to remote file `path` over SFTP (creating or truncating).
    pub async fn sftp_write_file(&self, path: &str, data: Vec<u8>) -> Result<()> {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let path = path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::write_file(&sftp_session, &path, &data).await
        })
        .await
    }

    /// Uploads a local file to `remote_path` in chunks, supporting `resume: true`.
    pub async fn upload_file(
        &self,
        local_path: impl AsRef<Path>,
        remote_path: &str,
        options: TransferOptions,
    ) -> Result<TransferResult> {
        self.upload_file_with_progress(local_path, remote_path, options, |_| {})
            .await
    }

    /// Uploads a local file to `remote_path` in chunks, invoking `on_progress` after each chunk.
    pub async fn upload_file_with_progress<F>(
        &self,
        local_path: impl AsRef<Path>,
        remote_path: &str,
        options: TransferOptions,
        on_progress: F,
    ) -> Result<TransferResult>
    where
        F: FnMut(TransferProgress) + Send + 'static,
    {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let local_path = local_path.as_ref().to_path_buf();
        let remote_path = remote_path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::upload_file(&sftp_session, &local_path, &remote_path, &options, on_progress).await
        })
        .await
    }

    /// Downloads `remote_path` to `local_path` in chunks, supporting `resume: true`.
    pub async fn download_file(
        &self,
        remote_path: &str,
        local_path: impl AsRef<Path>,
        options: TransferOptions,
    ) -> Result<TransferResult> {
        self.download_file_with_progress(remote_path, local_path, options, |_| {})
            .await
    }

    /// Downloads `remote_path` to `local_path` in chunks, invoking `on_progress` after each chunk.
    pub async fn download_file_with_progress<F>(
        &self,
        remote_path: &str,
        local_path: impl AsRef<Path>,
        options: TransferOptions,
        on_progress: F,
    ) -> Result<TransferResult>
    where
        F: FnMut(TransferProgress) + Send + 'static,
    {
        self.ensure_open()?;
        let state = Arc::clone(&self.inner);
        let local_path = local_path.as_ref().to_path_buf();
        let remote_path = remote_path.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            let sftp_session = ensure_sftp(&state).await?;
            sftp::download_file(&sftp_session, &remote_path, &local_path, &options, on_progress).await
        })
        .await
    }

    /// Opens a local TCP port forward (`-L`) from `bind_host:bind_port` to `target_host:target_port`.
    pub async fn forward_local(
        &self,
        bind_host: &str,
        bind_port: u16,
        target_host: &str,
        target_port: u16,
    ) -> Result<PortForwardHandle> {
        self.ensure_open()?;
        let handle = Arc::clone(&self.inner.handle);
        let runtime = self.inner.runtime.clone();
        let bind_host = bind_host.to_owned();
        let target_host = target_host.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            start_local_forward(handle, runtime, bind_host, bind_port, target_host, target_port).await
        })
        .await
    }

    /// Requests a remote port forward (`-R`) on `remote_bind_host:remote_bind_port` routed to
    /// `local_target_host:local_target_port`.
    pub async fn forward_remote(
        &self,
        remote_bind_host: &str,
        remote_bind_port: u16,
        local_target_host: &str,
        local_target_port: u16,
    ) -> Result<PortForwardHandle> {
        self.ensure_open()?;
        let handle = Arc::clone(&self.inner.handle);
        let remote_forwards = Arc::clone(&self.inner.remote_forwards);
        let disconnect_rx = self.inner.disconnect_rx.clone();
        let runtime = self.inner.runtime.clone();
        let remote_bind_host = remote_bind_host.to_owned();
        let local_target_host = local_target_host.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            start_remote_forward(
                handle,
                remote_forwards,
                disconnect_rx,
                runtime,
                remote_bind_host,
                remote_bind_port,
                local_target_host,
                local_target_port,
            )
            .await
        })
        .await
    }

    /// Starts a local RFC 1928 dynamic SOCKS5 proxy (`-D`) on `bind_host:bind_port`.
    pub async fn forward_socks5(&self, bind_host: &str, bind_port: u16) -> Result<PortForwardHandle> {
        self.ensure_open()?;
        let handle = Arc::clone(&self.inner.handle);
        let runtime = self.inner.runtime.clone();
        let bind_host = bind_host.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            start_socks5_forward(handle, runtime, bind_host, bind_port, None).await
        })
        .await
    }

    /// Starts a local RFC 1928 dynamic SOCKS5 proxy (`-D`) on `bind_host:bind_port` that checks
    /// every CONNECT target against `authorizer` before opening an SSH `direct-tcpip` channel.
    pub async fn forward_socks5_with_authorizer(
        &self,
        bind_host: &str,
        bind_port: u16,
        authorizer: Socks5Authorizer,
    ) -> Result<PortForwardHandle> {
        self.ensure_open()?;
        let handle = Arc::clone(&self.inner.handle);
        let runtime = self.inner.runtime.clone();
        let bind_host = bind_host.to_owned();
        run_on_handle(&self.inner.runtime, async move {
            start_socks5_forward(handle, runtime, bind_host, bind_port, Some(authorizer)).await
        })
        .await
    }

    /// Cleanly disconnects the SSH session, cancels in-flight remote forward setup, closes any
    /// cached SFTP subsystem, and disconnects outer `ProxyJump` sessions (idempotent).
    pub async fn disconnect(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);
        let _ = self.inner.disconnect_tx.send(true);
        let state = Arc::clone(&self.inner);
        let runtime = self.inner.runtime.clone();
        // Run cleanup in a detached runtime task so dropping the caller's future never abandons
        // teardown halfway through.
        let join = runtime.spawn(async move {
            disconnect_state_chain(state).await;
        });
        let _ = join.await;
        Ok(())
    }

    fn ensure_open(&self) -> Result<()> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(SshError::Closed("SSH session is closed".to_owned()));
        }
        Ok(())
    }
}

enum ShellCommand {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

struct ShellState {
    cmd_tx: mpsc::UnboundedSender<ShellCommand>,
    event_rx: AsyncMutex<mpsc::Receiver<ShellEvent>>,
    close_tx: watch::Sender<bool>,
    writer_done_rx: watch::Receiver<bool>,
    runtime: tokio::runtime::Handle,
    closed: Arc<AtomicBool>,
}

/// Interactive PTY shell handle opened via [`SshSession::open_shell`].
#[derive(Clone)]
pub struct SshShell {
    inner: Arc<ShellState>,
}

impl std::fmt::Debug for SshShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshShell").field("open", &self.is_open()).finish()
    }
}

impl SshShell {
    /// Returns `true` if the shell channel has not been closed.
    pub fn is_open(&self) -> bool {
        !self.inner.closed.load(Ordering::Acquire)
    }

    /// Writes bytes to the remote PTY shell standard input.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        if !self.is_open() {
            return Err(SshError::Closed("PTY shell is closed".to_owned()));
        }
        self.inner
            .cmd_tx
            .send(ShellCommand::Write(data.to_vec()))
            .map_err(|_| SshError::Closed("PTY shell channel is closed".to_owned()))
    }

    /// Sends a `window-change` PTY resize request (`cols` x `rows`).
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        if !self.is_open() {
            return Err(SshError::Closed("PTY shell is closed".to_owned()));
        }
        if cols == 0 || rows == 0 {
            return Err(SshError::InvalidArgument("PTY cols and rows must be greater than 0".to_owned()));
        }
        self.inner
            .cmd_tx
            .send(ShellCommand::Resize { cols, rows })
            .map_err(|_| SshError::Closed("PTY shell channel is closed".to_owned()))
    }

    /// Waits up to `timeout_ms` for the next [`ShellEvent`], returning `Ok(None)` on timeout.
    pub async fn read_event(&self, timeout_ms: Option<u32>) -> Result<Option<ShellEvent>> {
        let state = Arc::clone(&self.inner);
        run_on_handle(&self.inner.runtime, async move {
            match timeout_ms {
                Some(ms) => {
                    let read_fut = async {
                        let mut rx = state.event_rx.lock().await;
                        rx.recv().await
                    };
                    match tokio::time::timeout(Duration::from_millis(u64::from(ms)), read_fut).await {
                        Ok(Some(ev)) => {
                            if ev.kind == ShellEventKind::Eof {
                                state.closed.store(true, Ordering::Release);
                            }
                            Ok(Some(ev))
                        },
                        Ok(None) => {
                            state.closed.store(true, Ordering::Release);
                            Ok(None)
                        },
                        Err(_) => Ok(None),
                    }
                },
                None => {
                    let mut rx = state.event_rx.lock().await;
                    match rx.recv().await {
                        Some(ev) => {
                            if ev.kind == ShellEventKind::Eof {
                                state.closed.store(true, Ordering::Release);
                            }
                            Ok(Some(ev))
                        },
                        None => {
                            state.closed.store(true, Ordering::Release);
                            Ok(None)
                        },
                    }
                },
            }
        })
        .await
    }

    /// Drains all currently queued [`ShellEvent`]s without blocking.
    pub async fn poll_events(&self) -> Result<Vec<ShellEvent>> {
        let state = Arc::clone(&self.inner);
        run_on_handle(&self.inner.runtime, async move {
            let Ok(mut rx) = state.event_rx.try_lock() else {
                return Ok(Vec::new());
            };
            let mut events = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if ev.kind == ShellEventKind::Eof {
                    state.closed.store(true, Ordering::Release);
                }
                events.push(ev);
            }
            Ok(events)
        })
        .await
    }

    /// Closes the interactive PTY shell cleanly and waits for channel shutdown (idempotent).
    pub async fn close(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);
        let _ = self.inner.close_tx.send(true);
        let _ = self.inner.cmd_tx.send(ShellCommand::Close);
        let mut done_rx = self.inner.writer_done_rx.clone();
        run_on_handle(&self.inner.runtime, async move {
            let _ = tokio::time::timeout(DISCONNECT_BUDGET, wait_signal(&mut done_rx)).await;
            Ok(())
        })
        .await
    }
}

async fn disconnect_state_chain(root: Arc<SessionState>) {
    let mut stack = vec![root];
    while let Some(state) = stack.pop() {
        state.closed.store(true, Ordering::Release);
        let _ = state.disconnect_tx.send(true);
        let _serial = state.disconnect_lock.lock().await;
        if state.disconnected.load(Ordering::Acquire) {
            continue;
        }
        let _ = tokio::time::timeout(DISCONNECT_BUDGET, async {
            if let Some(sftp_session) = state.sftp.lock().await.take() {
                let _ = sftp_session.close().await;
            }
        })
        .await;
        let _ = tokio::time::timeout(DISCONNECT_BUDGET, async {
            let guard = state.handle.read().await;
            let _ = guard
                .disconnect(Disconnect::ByApplication, "client disconnected", "en")
                .await;
        })
        .await;
        state.disconnected.store(true, Ordering::Release);
        for outer in &state.outer_sessions {
            stack.push(Arc::clone(&outer.inner));
        }
    }
}

async fn connect_inner(options: SshConnectOptions) -> Result<SshSession> {
    if options.host.trim().is_empty() {
        return Err(SshError::InvalidArgument("SSH target host must not be empty".to_owned()));
    }

    let mut outer_sessions: Vec<SshSession> = Vec::new();
    let jump_hosts = options.jump_hosts.clone().unwrap_or_default();
    let jump_count = jump_hosts.len() as u32;

    for jump in jump_hosts {
        let hop_res = connect_single_hop(
            &jump.host,
            jump.port.unwrap_or(22),
            &jump.username,
            &jump.auth,
            jump.host_key_policy.unwrap_or_default(),
            jump.known_hosts_path.as_deref().map(PathBuf::from),
            jump.connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            None,
            None,
            outer_sessions.last(),
            0,
            Vec::new(),
        )
        .await;
        match hop_res {
            Ok(hop_session) => outer_sessions.push(hop_session),
            Err(err) => {
                for outer in outer_sessions.iter().rev() {
                    let _ = outer.disconnect().await;
                }
                return Err(err);
            },
        }
    }

    let parent = outer_sessions.last().cloned();
    let target_res = connect_single_hop(
        &options.host,
        options.port.unwrap_or(22),
        &options.username,
        &options.auth,
        options.host_key_policy.unwrap_or_default(),
        options.known_hosts_path.as_deref().map(PathBuf::from),
        options.connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
        options.keepalive_interval_secs,
        options.keepalive_max,
        parent.as_ref(),
        jump_count,
        outer_sessions.clone(),
    )
    .await;

    if target_res.is_err() {
        for outer in outer_sessions.iter().rev() {
            let _ = outer.disconnect().await;
        }
    }
    target_res
}

#[allow(clippy::too_many_arguments)]
async fn connect_single_hop(
    host: &str,
    port: u16,
    username: &str,
    auth: &crate::types::SshAuthConfig,
    policy: HostKeyPolicy,
    known_hosts_path: Option<PathBuf>,
    connect_timeout_ms: u32,
    keepalive_interval_secs: Option<u32>,
    keepalive_max: Option<u32>,
    via_outer: Option<&SshSession>,
    jump_count: u32,
    outer_sessions: Vec<SshSession>,
) -> Result<SshSession> {
    let mut cfg = Config {
        nodelay: true,
        ..Config::default()
    };
    if let Some(secs) = keepalive_interval_secs
        && secs > 0
    {
        cfg.keepalive_interval = Some(Duration::from_secs(u64::from(secs)));
    }
    if let Some(max) = keepalive_max {
        cfg.keepalive_max = max as usize;
    }
    let config = Arc::new(cfg);

    let verified_key = Arc::new(Mutex::new(None));
    let rejection_error = Arc::new(Mutex::new(None));
    let remote_forwards: RemoteForwardMap = Arc::new(Mutex::new(HashMap::new()));

    let handler = SshClientHandler {
        host: host.to_owned(),
        port,
        policy,
        known_hosts_path,
        verified_key: Arc::clone(&verified_key),
        rejection_error: Arc::clone(&rejection_error),
        remote_forwards: Arc::clone(&remote_forwards),
    };

    let timeout = Duration::from_millis(u64::from(connect_timeout_ms.max(100)));
    let deadline = tokio::time::Instant::now() + timeout;

    let connect_res = if let Some(outer) = via_outer {
        let tunnel_fut = async {
            let channel = {
                let guard = outer.inner.handle.read().await;
                guard
                    .channel_open_direct_tcpip(host.to_owned(), u32::from(port), "127.0.0.1", 0)
                    .await
                    .map_err(|err| {
                        SshError::Connection(format!("open ProxyJump tunnel to {host}:{port}: {err}"))
                    })?
            };
            let stream = channel.into_stream();
            client::connect_stream(config, stream, handler)
                .await
                .map_err(|err| map_connect_error(err, &rejection_error, host, port))
        };
        tokio::time::timeout_at(deadline, tunnel_fut)
            .await
            .map_err(|_| {
                SshError::Timeout(format!(
                    "ProxyJump SSH connect to {host}:{port} timed out after {connect_timeout_ms}ms"
                ))
            })??
    } else {
        let addr = (host, port);
        let direct_fut = async {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|err| SshError::Connection(format!("TCP connect to {host}:{port} failed: {err}")))?;
            let _ = tcp.set_nodelay(true);
            client::connect_stream(config, tcp, handler)
                .await
                .map_err(|err| map_connect_error(err, &rejection_error, host, port))
        };
        tokio::time::timeout_at(deadline, direct_fut)
            .await
            .map_err(|_| {
                SshError::Timeout(format!(
                    "SSH connect to {host}:{port} timed out after {connect_timeout_ms}ms"
                ))
            })??
    };

    let mut handle = connect_res;
    tokio::time::timeout_at(deadline, authenticate_handle(&mut handle, username, auth))
        .await
        .map_err(|_| {
            SshError::Timeout(format!(
                "SSH authentication with {host}:{port} timed out after {connect_timeout_ms}ms"
            ))
        })??;

    let host_key = verified_key
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
        .ok_or_else(|| {
            SshError::Protocol("SSH handshake completed without server host key info".to_owned())
        })?;

    let (disconnect_tx, disconnect_rx) = watch::channel(false);

    Ok(SshSession {
        inner: Arc::new(SessionState {
            host: host.to_owned(),
            port,
            username: username.to_owned(),
            host_key,
            jump_count,
            handle: Arc::new(RwLock::new(handle)),
            remote_forwards,
            sftp: AsyncMutex::new(None),
            outer_sessions,
            runtime: tokio::runtime::Handle::current(),
            disconnect_tx,
            disconnect_rx,
            disconnect_lock: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        }),
    })
}

fn map_connect_error(
    err: russh::Error,
    rejection_error: &Arc<Mutex<Option<SshError>>>,
    host: &str,
    port: u16,
) -> SshError {
    if let Ok(mut slot) = rejection_error.lock()
        && let Some(rejected) = slot.take()
    {
        return rejected;
    }
    SshError::Connection(format!("SSH handshake with {host}:{port} failed: {err}"))
}

async fn await_channel_reply(
    channel: &mut Channel<Msg>,
    request_name: &str,
    buffered_events: Option<&mut Vec<ShellEvent>>,
) -> Result<()> {
    let mut buffered = buffered_events;
    let mut buffered_bytes = 0usize;
    let wait_fut = async {
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) => {
                    return Err(SshError::Protocol(format!(
                        "remote server rejected SSH {request_name} request"
                    )));
                },
                Some(ChannelMsg::Data { data }) => {
                    if let Some(ref mut queue) = buffered {
                        buffered_bytes = buffered_bytes.saturating_add(data.len());
                        if queue.len() >= SHELL_EVENT_QUEUE_CAPACITY || buffered_bytes > MAX_EARLY_SHELL_BYTES
                        {
                            return Err(SshError::Protocol(format!(
                                "SSH channel output exceeded buffer limit while awaiting {request_name} reply"
                            )));
                        }
                        queue.push(ShellEvent {
                            kind: ShellEventKind::Stdout,
                            data: String::from_utf8_lossy(&data).into_owned(),
                            exit_code: None,
                        });
                    }
                },
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    if let Some(ref mut queue) = buffered {
                        buffered_bytes = buffered_bytes.saturating_add(data.len());
                        if queue.len() >= SHELL_EVENT_QUEUE_CAPACITY || buffered_bytes > MAX_EARLY_SHELL_BYTES
                        {
                            return Err(SshError::Protocol(format!(
                                "SSH channel output exceeded buffer limit while awaiting {request_name} reply"
                            )));
                        }
                        queue.push(ShellEvent {
                            kind: ShellEventKind::Stderr,
                            data: String::from_utf8_lossy(&data).into_owned(),
                            exit_code: None,
                        });
                    }
                },
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    if let Some(ref mut queue) = buffered
                        && queue.len() < SHELL_EVENT_QUEUE_CAPACITY
                    {
                        queue.push(ShellEvent {
                            kind: ShellEventKind::Exit,
                            data: String::new(),
                            exit_code: Some(exit_status as i32),
                        });
                    }
                },
                Some(ChannelMsg::Close) | None => {
                    return Err(SshError::Protocol(format!(
                        "SSH channel closed while awaiting {request_name} reply"
                    )));
                },
                _ => {},
            }
        }
    };

    match tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, wait_fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            let _ = tokio::time::timeout(CLOSE_BUDGET, channel.close()).await;
            Err(err)
        },
        Err(_) => {
            let _ = tokio::time::timeout(CLOSE_BUDGET, channel.close()).await;
            Err(SshError::Timeout(format!("timed out awaiting SSH {request_name} reply")))
        },
    }
}

async fn exec_inner(state: &SessionState, command: &str, options: ExecOptions) -> Result<ExecResult> {
    let started = Instant::now();
    let deadline = options
        .timeout_ms
        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(u64::from(ms)));

    let open_fut = async {
        let guard = state.handle.read().await;
        guard.channel_open_session().await.map_err(SshError::from)
    };
    let mut channel = match deadline {
        Some(dl) => match tokio::time::timeout_at(dl, open_fut).await {
            Ok(res) => res?,
            Err(_) => {
                return Ok(ExecResult {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: None,
                    signal: None,
                    timed_out: true,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            },
        },
        None => open_fut.await?,
    };

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut signal: Option<String> = None;
    let mut timed_out = false;

    let run_exec = async {
        if let Some(vars) = &options.env {
            for var in vars {
                let _ = channel.set_env(false, &var.name, &var.value).await;
            }
        }

        if options.pty.unwrap_or(false) {
            let term = options.term.as_deref().unwrap_or(DEFAULT_SHELL_TERM);
            let cols = options.cols.unwrap_or(DEFAULT_SHELL_COLS);
            let rows = options.rows.unwrap_or(DEFAULT_SHELL_ROWS);
            channel.request_pty(true, term, cols, rows, 0, 0, &[]).await?;
            await_channel_reply(&mut channel, "pty", None).await?;
        }

        channel.exec(true, command).await?;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Failure => {
                    return Err(SshError::Protocol("remote server rejected SSH exec request".to_owned()));
                },
                ChannelMsg::Data { data } => stdout_buf.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    stderr_buf.extend_from_slice(&data);
                },
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status as i32);
                },
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    signal = Some(format!("{signal_name:?}"));
                },
                ChannelMsg::Close => break,
                _ => {},
            }
        }
        Ok(())
    };

    let exec_res = match deadline {
        Some(dl) => match tokio::time::timeout_at(dl, run_exec).await {
            Ok(res) => res,
            Err(_) => {
                timed_out = true;
                let _ = tokio::time::timeout(CLOSE_BUDGET, channel.close()).await;
                Ok(())
            },
        },
        None => run_exec.await,
    };

    if let Err(err) = exec_res {
        let _ = tokio::time::timeout(CLOSE_BUDGET, channel.close()).await;
        return Err(err);
    }

    Ok(ExecResult {
        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
        exit_code,
        signal,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

async fn open_shell_inner(
    state: &SessionState,
    runtime: tokio::runtime::Handle,
    options: ShellOptions,
) -> Result<SshShell> {
    let mut channel = {
        let guard = state.handle.read().await;
        guard.channel_open_session().await?
    };

    if let Some(vars) = &options.env {
        for var in vars {
            let _ = channel.set_env(false, &var.name, &var.value).await;
        }
    }

    let term = options.term.as_deref().unwrap_or(DEFAULT_SHELL_TERM);
    let cols = options.cols.unwrap_or(DEFAULT_SHELL_COLS);
    let rows = options.rows.unwrap_or(DEFAULT_SHELL_ROWS);

    channel.request_pty(true, term, cols, rows, 0, 0, &[]).await?;
    await_channel_reply(&mut channel, "pty", None).await?;

    let mut early_events = Vec::new();
    channel.request_shell(true).await?;
    await_channel_reply(&mut channel, "shell", Some(&mut early_events)).await?;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();
    let (event_tx, event_rx) = mpsc::channel::<ShellEvent>(SHELL_EVENT_QUEUE_CAPACITY);
    let (close_tx, close_rx) = watch::channel(false);
    let (writer_done_tx, writer_done_rx) = watch::channel(false);
    let closed = Arc::new(AtomicBool::new(false));

    let (mut read_half, write_half) = channel.split();

    // Reader task: continuously drains remote PTY output/status until ChannelMsg::Close using
    // non-blocking `try_send` so an unconsumed PTY can never stall the shared russh session loop
    // (closing only this PTY channel on overflow), and never losing ExitStatus between Eof & Close.
    let closed_reader = Arc::clone(&closed);
    let close_tx_reader = close_tx.clone();
    let mut close_rx_reader = close_rx.clone();
    tokio::spawn(async move {
        for ev in early_events {
            if event_tx.try_send(ev).is_err() {
                closed_reader.store(true, Ordering::Release);
                let _ = close_tx_reader.send(true);
                return;
            }
        }

        loop {
            let incoming = tokio::select! {
                biased;
                _ = wait_signal(&mut close_rx_reader) => break,
                msg = read_half.wait() => msg,
            };

            let maybe_event = match incoming {
                Some(ChannelMsg::Data { data }) => Some((
                    ShellEvent {
                        kind: ShellEventKind::Stdout,
                        data: String::from_utf8_lossy(&data).into_owned(),
                        exit_code: None,
                    },
                    false,
                )),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => Some((
                    ShellEvent {
                        kind: ShellEventKind::Stderr,
                        data: String::from_utf8_lossy(&data).into_owned(),
                        exit_code: None,
                    },
                    false,
                )),
                Some(ChannelMsg::ExitStatus { exit_status }) => Some((
                    ShellEvent {
                        kind: ShellEventKind::Exit,
                        data: String::new(),
                        exit_code: Some(exit_status as i32),
                    },
                    false,
                )),
                // Keep reading on Eof so trailing ExitStatus arrives before Close.
                Some(ChannelMsg::Eof) => None,
                Some(ChannelMsg::Close) | None => Some((
                    ShellEvent {
                        kind: ShellEventKind::Eof,
                        data: String::new(),
                        exit_code: None,
                    },
                    true,
                )),
                _ => None,
            };

            if let Some((ev, is_terminal)) = maybe_event
                && (event_tx.try_send(ev).is_err() || is_terminal)
            {
                break;
            }
        }

        closed_reader.store(true, Ordering::Release);
        let _ = close_tx_reader.send(true);
    });

    // Writer task: isolates stdin/resize writes from the reader and cancels window-blocked writes
    // immediately when close_rx fires.
    let closed_writer = Arc::clone(&closed);
    let mut close_rx_writer = close_rx;
    tokio::spawn(async move {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = wait_signal(&mut close_rx_writer) => break,
                cmd = cmd_rx.recv() => cmd,
            };

            match cmd {
                Some(ShellCommand::Write(bytes)) => {
                    let write_ok = tokio::select! {
                        biased;
                        _ = wait_signal(&mut close_rx_writer) => false,
                        res = write_half.data(&bytes[..]) => res.is_ok(),
                    };
                    if !write_ok {
                        break;
                    }
                },
                Some(ShellCommand::Resize { cols, rows }) => {
                    let resize_ok = tokio::select! {
                        biased;
                        _ = wait_signal(&mut close_rx_writer) => false,
                        res = write_half.window_change(cols, rows, 0, 0) => res.is_ok(),
                    };
                    if !resize_ok {
                        break;
                    }
                },
                Some(ShellCommand::Close) | None => break,
            }
        }

        let _ = tokio::time::timeout(CLOSE_BUDGET, write_half.eof()).await;
        let _ = tokio::time::timeout(CLOSE_BUDGET, write_half.close()).await;
        closed_writer.store(true, Ordering::Release);
        let _ = writer_done_tx.send(true);
    });

    Ok(SshShell {
        inner: Arc::new(ShellState {
            cmd_tx,
            event_rx: AsyncMutex::new(event_rx),
            close_tx,
            writer_done_rx,
            runtime,
            closed,
        }),
    })
}

async fn ensure_sftp(state: &SessionState) -> Result<Arc<SftpSession>> {
    let mut disconnect_rx = state.disconnect_rx.clone();
    let mut slot = tokio::select! {
        biased;
        _ = wait_signal(&mut disconnect_rx) => {
            return Err(SshError::Closed("SSH session is closed".to_owned()));
        }
        guard = state.sftp.lock() => guard,
    };
    if let Some(existing) = slot.as_ref() {
        return Ok(Arc::clone(existing));
    }

    let init_fut = async {
        let mut channel = {
            let guard = state.handle.read().await;
            guard.channel_open_session().await?
        };
        channel.request_subsystem(true, "sftp").await?;
        await_channel_reply(&mut channel, "sftp subsystem", None).await?;
        let sftp_session = Arc::new(SftpSession::new(channel.into_stream()).await?);
        Ok::<_, SshError>(sftp_session)
    };

    let sftp_session = tokio::select! {
        biased;
        _ = wait_signal(&mut disconnect_rx) => {
            return Err(SshError::Closed("SSH session disconnected during SFTP initialization".to_owned()));
        }
        res = tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, init_fut) => match res {
            Ok(inner) => inner?,
            Err(_) => {
                return Err(SshError::Timeout("SFTP subsystem initialization timed out".to_owned()));
            },
        }
    };

    *slot = Some(Arc::clone(&sftp_session));
    Ok(sftp_session)
}
