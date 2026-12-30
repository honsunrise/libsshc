//! Local (`-L`), remote (`-R`), and dynamic RFC 1928 SOCKS5 (`-D`) SSH port forwarding.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::Handle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, oneshot, watch};

use crate::client::SshClientHandler;
use crate::error::{Result, SshError};
use crate::runtime::run_on_handle;
use crate::types::{ForwardInfo, ForwardKind};

static NEXT_FORWARD_ID: AtomicU64 = AtomicU64::new(1);

const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const REMOTE_FORWARD_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_LISTENER_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) type RemoteForwardMap = Arc<Mutex<HashMap<(String, u16), (String, u16)>>>;

/// Target authorization callback invoked before opening each SOCKS5 `direct-tcpip` tunnel.
///
/// Returning `false` rejects the client CONNECT request with RFC 1928 status `0x02`
/// ("connection not allowed by ruleset").
pub type Socks5Authorizer = Arc<dyn Fn(&str, u16) -> bool + Send + Sync>;

pub(crate) fn next_forward_id(prefix: &str) -> String {
    let seq = NEXT_FORWARD_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

async fn wait_stopped(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

enum ForwardStopAction {
    LocalWatcher {
        stop_tx: watch::Sender<bool>,
        stopped_rx: watch::Receiver<bool>,
    },
    Remote {
        handle: Arc<RwLock<Handle<SshClientHandler>>>,
        remote_forwards: RemoteForwardMap,
        bind_host: String,
        bind_port: u16,
    },
}

/// Active SSH port forward handle (`-L`, `-R`, or `-D` SOCKS5).
///
/// Stopping or dropping this handle terminates the listener or cancels the remote forward.
pub struct PortForwardHandle {
    info: ForwardInfo,
    active: Arc<AtomicBool>,
    runtime: tokio::runtime::Handle,
    stop_action: Mutex<Option<ForwardStopAction>>,
}

impl std::fmt::Debug for PortForwardHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortForwardHandle")
            .field("info", &self.info())
            .finish()
    }
}

impl PortForwardHandle {
    /// Returns metadata describing this forward tunnel, including the resolved listening port.
    pub fn info(&self) -> ForwardInfo {
        let mut info = self.info.clone();
        info.active = self.is_active();
        info
    }

    /// Returns whether this forward tunnel is currently active.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Returns the effective listening bind port (useful when port `0` was requested).
    pub fn bind_port(&self) -> u16 {
        self.info.bind_port
    }

    /// Cleanly stops this port forward tunnel and waits for the listener/forward release (idempotent).
    pub async fn stop(&self) -> Result<()> {
        let action = {
            let mut guard = self
                .stop_action
                .lock()
                .map_err(|_| SshError::Forward("forward handle lock poisoned".to_owned()))?;
            guard.take()
        };

        match action {
            None => {
                self.active.store(false, Ordering::Release);
                Ok(())
            },
            Some(ForwardStopAction::LocalWatcher {
                stop_tx,
                mut stopped_rx,
            }) => {
                self.active.store(false, Ordering::Release);
                let _ = stop_tx.send(true);
                run_on_handle(&self.runtime, async move {
                    let _ = tokio::time::timeout(STOP_LISTENER_TIMEOUT, wait_stopped(&mut stopped_rx)).await;
                    Ok(())
                })
                .await
            },
            Some(ForwardStopAction::Remote {
                handle,
                remote_forwards,
                bind_host,
                bind_port,
            }) => {
                let handle_cancel = Arc::clone(&handle);
                let host_cancel = bind_host.clone();
                let cancel_timed_out = run_on_handle(&self.runtime, async move {
                    let res = tokio::time::timeout(STOP_LISTENER_TIMEOUT, async {
                        let guard = handle_cancel.read().await;
                        let _ = guard
                            .cancel_tcpip_forward(host_cancel, u32::from(bind_port))
                            .await;
                    })
                    .await;
                    Ok(res.is_err())
                })
                .await?;

                if cancel_timed_out {
                    if let Ok(mut guard) = self.stop_action.lock()
                        && guard.is_none()
                    {
                        *guard = Some(ForwardStopAction::Remote {
                            handle,
                            remote_forwards,
                            bind_host: bind_host.clone(),
                            bind_port,
                        });
                    }
                    return Err(SshError::Timeout(format!(
                        "timed out cancelling remote forward {bind_host}:{bind_port}"
                    )));
                }

                self.active.store(false, Ordering::Release);
                if let Ok(mut map) = remote_forwards.lock() {
                    map.remove(&(bind_host, bind_port));
                }
                Ok(())
            },
        }
    }
}

impl Drop for PortForwardHandle {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        let action = self.stop_action.lock().ok().and_then(|mut g| g.take());
        match action {
            Some(ForwardStopAction::LocalWatcher { stop_tx, .. }) => {
                let _ = stop_tx.send(true);
            },
            Some(ForwardStopAction::Remote {
                handle,
                remote_forwards,
                bind_host,
                bind_port,
            }) => {
                if let Ok(mut map) = remote_forwards.lock() {
                    map.remove(&(bind_host.clone(), bind_port));
                }
                self.runtime.spawn(async move {
                    let _ = tokio::time::timeout(STOP_LISTENER_TIMEOUT, async {
                        let guard = handle.read().await;
                        let _ = guard.cancel_tcpip_forward(bind_host, u32::from(bind_port)).await;
                    })
                    .await;
                });
            },
            None => {},
        }
    }
}

async fn open_direct_tcpip_cancellable(
    ssh_handle: Arc<RwLock<Handle<SshClientHandler>>>,
    dst_host: String,
    dst_port: u16,
    originator_ip: String,
    originator_port: u16,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<russh::Channel<russh::client::Msg>> {
    if *stop_rx.borrow() {
        return None;
    }
    let (tx, rx) = oneshot::channel::<Option<russh::Channel<russh::client::Msg>>>();
    tokio::spawn(async move {
        let open_res = {
            let guard = ssh_handle.read().await;
            guard
                .channel_open_direct_tcpip(
                    dst_host,
                    u32::from(dst_port),
                    originator_ip,
                    u32::from(originator_port),
                )
                .await
        };
        match open_res {
            Ok(channel) => {
                if let Err(Some(orphaned)) = tx.send(Some(channel)) {
                    let _ = orphaned.close().await;
                }
            },
            Err(_) => {
                let _ = tx.send(None);
            },
        }
    });

    let ch = tokio::select! {
        biased;
        _ = wait_stopped(stop_rx) => return None,
        res = rx => res.ok().flatten(),
    }?;

    if *stop_rx.borrow() {
        let _ = ch.close().await;
        return None;
    }
    Some(ch)
}

/// Starts a local TCP port forward (`-L`): accepts connections on `bind_host:bind_port` and
/// tunnels each connection to `target_host:target_port` via SSH `direct-tcpip`.
pub(crate) async fn start_local_forward(
    handle: Arc<RwLock<Handle<SshClientHandler>>>,
    runtime: tokio::runtime::Handle,
    bind_host: String,
    bind_port: u16,
    target_host: String,
    target_port: u16,
) -> Result<PortForwardHandle> {
    if target_host.trim().is_empty() || target_port == 0 {
        return Err(SshError::InvalidArgument(
            "local forward target host and non-zero port are required".to_owned(),
        ));
    }

    let listener = TcpListener::bind((bind_host.as_str(), bind_port))
        .await
        .map_err(|err| SshError::Forward(format!("bind local forward {bind_host}:{bind_port}: {err}")))?;
    let actual_addr = listener.local_addr()?;
    let actual_port = actual_addr.port();
    let effective_bind_host = actual_addr.ip().to_string();

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (stopped_tx, stopped_rx) = watch::channel(false);
    let active = Arc::new(AtomicBool::new(true));
    let active_bg = Arc::clone(&active);
    let target_host_bg = target_host.clone();

    runtime.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((mut tcp, peer)) => {
                            let ssh_handle = Arc::clone(&handle);
                            let dst_host = target_host_bg.clone();
                            let mut conn_stop = stop_rx.clone();
                            tokio::spawn(async move {
                                if let Some(channel) = open_direct_tcpip_cancellable(
                                    ssh_handle,
                                    dst_host,
                                    target_port,
                                    peer.ip().to_string(),
                                    peer.port(),
                                    &mut conn_stop,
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
        drop(listener);
        active_bg.store(false, Ordering::Release);
        let _ = stopped_tx.send(true);
    });

    Ok(PortForwardHandle {
        info: ForwardInfo {
            id: next_forward_id("local"),
            kind: ForwardKind::Local,
            bind_host: effective_bind_host,
            bind_port: actual_port,
            target_host: Some(target_host),
            target_port: Some(target_port),
            active: true,
        },
        active,
        runtime,
        stop_action: Mutex::new(Some(ForwardStopAction::LocalWatcher { stop_tx, stopped_rx })),
    })
}

/// Requests a remote port forward (`-R`) from the SSH server and routes incoming
/// `forwarded-tcpip` channels to `local_target_host:local_target_port`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_remote_forward(
    handle: Arc<RwLock<Handle<SshClientHandler>>>,
    remote_forwards: RemoteForwardMap,
    mut disconnect_rx: watch::Receiver<bool>,
    runtime: tokio::runtime::Handle,
    remote_bind_host: String,
    remote_bind_port: u16,
    local_target_host: String,
    local_target_port: u16,
) -> Result<PortForwardHandle> {
    if local_target_host.trim().is_empty() || local_target_port == 0 {
        return Err(SshError::InvalidArgument(
            "remote forward local target host and non-zero port are required".to_owned(),
        ));
    }

    // Spawn the setup task so cancelling the caller's future mid-flight still cleans up any
    // pre-registered route and cancels the server-side listener if it succeeded.
    let (result_tx, result_rx) = oneshot::channel::<Result<PortForwardHandle>>();
    let task_runtime = runtime.clone();

    runtime.spawn(async move {
        let mut pre_registered_key: Option<(String, u16)> = None;
        if remote_bind_port != 0 {
            let mut map = match remote_forwards.lock() {
                Ok(m) => m,
                Err(_) => {
                    let _ =
                        result_tx.send(Err(SshError::Forward("remote forward table poisoned".to_owned())));
                    return;
                },
            };
            let key = (remote_bind_host.clone(), remote_bind_port);
            if map.contains_key(&key) {
                let _ = result_tx.send(Err(SshError::Forward(format!(
                    "remote forward already active for {remote_bind_host}:{remote_bind_port}"
                ))));
                return;
            }
            map.insert(key.clone(), (local_target_host.clone(), local_target_port));
            pre_registered_key = Some(key);
        }

        let bound_port_res = tokio::select! {
            biased;
            _ = wait_stopped(&mut disconnect_rx) => {
                Err(SshError::Closed("SSH session disconnected during remote forward setup".to_owned()))
            }
            res = tokio::time::timeout(REMOTE_FORWARD_TIMEOUT, async {
                let mut guard = handle.write().await;
                guard
                    .tcpip_forward(remote_bind_host.clone(), u32::from(remote_bind_port))
                    .await
            }) => match res {
                Ok(Ok(port)) => Ok(port),
                Ok(Err(err)) => Err(SshError::Forward(format!(
                    "remote tcpip-forward request for {remote_bind_host}:{remote_bind_port} failed: {err}"
                ))),
                Err(_) => Err(SshError::Timeout(format!(
                    "remote tcpip-forward request for {remote_bind_host}:{remote_bind_port} timed out"
                ))),
            }
        };

        let returned_port = match bound_port_res {
            Ok(p) => p,
            Err(err) => {
                if let Some(key) = pre_registered_key
                    && let Ok(mut map) = remote_forwards.lock()
                {
                    map.remove(&key);
                }
                let _ = result_tx.send(Err(err));
                return;
            },
        };

        let actual_port = if returned_port > 0 {
            match u16::try_from(returned_port) {
                Ok(p) => p,
                Err(_) => {
                    if let Some(key) = pre_registered_key
                        && let Ok(mut map) = remote_forwards.lock()
                    {
                        map.remove(&key);
                    }
                    let _ = tokio::time::timeout(STOP_LISTENER_TIMEOUT, async {
                        let guard = handle.read().await;
                        let _ = guard
                            .cancel_tcpip_forward(remote_bind_host.clone(), returned_port)
                            .await;
                    })
                    .await;
                    let _ = result_tx.send(Err(SshError::Forward(format!(
                        "server returned out-of-range forwarded port {returned_port}"
                    ))));
                    return;
                },
            }
        } else if remote_bind_port > 0 {
            remote_bind_port
        } else {
            let _ = result_tx.send(Err(SshError::Forward(
                "server did not return an allocated remote forward port".to_owned(),
            )));
            return;
        };

        let register_res: std::result::Result<(), String> = (|| {
            let mut map = remote_forwards
                .lock()
                .map_err(|_| "remote forward table poisoned".to_owned())?;
            if let Some(ref pre_key) = pre_registered_key
                && pre_key.1 != actual_port
            {
                map.remove(pre_key);
                if map.contains_key(&(remote_bind_host.clone(), actual_port)) {
                    return Err(format!(
                        "remote forward already active for {remote_bind_host}:{actual_port}"
                    ));
                }
            }
            if pre_registered_key.is_none() && map.contains_key(&(remote_bind_host.clone(), actual_port)) {
                return Err(format!("remote forward already active for {remote_bind_host}:{actual_port}"));
            }
            map.insert(
                (remote_bind_host.clone(), actual_port),
                (local_target_host.clone(), local_target_port),
            );
            Ok(())
        })();

        if let Err(err_msg) = register_res {
            let _ = tokio::time::timeout(STOP_LISTENER_TIMEOUT, async {
                let guard = handle.read().await;
                let _ = guard
                    .cancel_tcpip_forward(remote_bind_host.clone(), u32::from(actual_port))
                    .await;
            })
            .await;
            let _ = result_tx.send(Err(SshError::Forward(err_msg)));
            return;
        }

        let active = Arc::new(AtomicBool::new(true));
        let fwd_handle = PortForwardHandle {
            info: ForwardInfo {
                id: next_forward_id("remote"),
                kind: ForwardKind::Remote,
                bind_host: remote_bind_host.clone(),
                bind_port: actual_port,
                target_host: Some(local_target_host),
                target_port: Some(local_target_port),
                active: true,
            },
            active,
            runtime: task_runtime,
            stop_action: Mutex::new(Some(ForwardStopAction::Remote {
                handle,
                remote_forwards,
                bind_host: remote_bind_host,
                bind_port: actual_port,
            })),
        };

        if let Err(Ok(orphaned)) = result_tx.send(Ok(fwd_handle)) {
            // Caller dropped its future before receiving the handle; release immediately.
            let _ = orphaned.stop().await;
        }
    });

    result_rx
        .await
        .map_err(|_| SshError::Forward("remote forward setup task cancelled".to_owned()))?
}

/// Starts a local dynamic RFC 1928 SOCKS5 proxy (`-D`) forwarding CONNECT targets over SSH
/// `direct-tcpip` channels, optionally checking each destination against `authorizer`.
pub(crate) async fn start_socks5_forward(
    handle: Arc<RwLock<Handle<SshClientHandler>>>,
    runtime: tokio::runtime::Handle,
    bind_host: String,
    bind_port: u16,
    authorizer: Option<Socks5Authorizer>,
) -> Result<PortForwardHandle> {
    let listener = TcpListener::bind((bind_host.as_str(), bind_port))
        .await
        .map_err(|err| SshError::Forward(format!("bind SOCKS5 listener {bind_host}:{bind_port}: {err}")))?;
    let actual_addr = listener.local_addr()?;
    let actual_port = actual_addr.port();
    let effective_bind_host = actual_addr.ip().to_string();

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (stopped_tx, stopped_rx) = watch::channel(false);
    let active = Arc::new(AtomicBool::new(true));
    let active_bg = Arc::clone(&active);

    runtime.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let ssh_handle = Arc::clone(&handle);
                            let auth = authorizer.clone();
                            let conn_stop = stop_rx.clone();
                            tokio::spawn(async move {
                                let _ = handle_socks5_client(stream, peer, ssh_handle, auth, conn_stop).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        drop(listener);
        active_bg.store(false, Ordering::Release);
        let _ = stopped_tx.send(true);
    });

    Ok(PortForwardHandle {
        info: ForwardInfo {
            id: next_forward_id("socks5"),
            kind: ForwardKind::DynamicSocks5,
            bind_host: effective_bind_host,
            bind_port: actual_port,
            target_host: None,
            target_port: None,
            active: true,
        },
        active,
        runtime,
        stop_action: Mutex::new(Some(ForwardStopAction::LocalWatcher { stop_tx, stopped_rx })),
    })
}

async fn handle_socks5_client(
    mut tcp: TcpStream,
    peer: std::net::SocketAddr,
    ssh_handle: Arc<RwLock<Handle<SshClientHandler>>>,
    authorizer: Option<Socks5Authorizer>,
    mut stop_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    if *stop_rx.borrow() {
        return Ok(());
    }

    let stop_check = stop_rx.clone();
    let channel_opt = tokio::select! {
        biased;
        _ = wait_stopped(&mut stop_rx) => return Ok(()),
        res = tokio::time::timeout(
            SOCKS5_HANDSHAKE_TIMEOUT,
            socks5_negotiate_and_open(&mut tcp, peer, &ssh_handle, authorizer.as_ref(), &stop_check),
        ) => match res {
            Ok(Ok(ch)) => ch,
            Ok(Err(err)) => return Err(err),
            Err(_) => return Ok(()),
        }
    };

    let Some(channel) = channel_opt else {
        return Ok(());
    };

    if *stop_rx.borrow() {
        let _ = channel.close().await;
        return Ok(());
    }

    // Success reply
    tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    let mut ssh_stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ssh_stream).await;
    Ok(())
}

async fn socks5_negotiate_and_open(
    tcp: &mut TcpStream,
    peer: std::net::SocketAddr,
    ssh_handle: &Arc<RwLock<Handle<SshClientHandler>>>,
    authorizer: Option<&Socks5Authorizer>,
    stop_rx: &watch::Receiver<bool>,
) -> std::io::Result<Option<russh::Channel<russh::client::Msg>>> {
    // 1. Greeting: VER(1), NMETHODS(1), METHODS(1..255)
    let mut greeting = [0u8; 2];
    tcp.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Ok(None);
    }
    let nmethods = usize::from(greeting[1]);
    let mut methods = vec![0u8; nmethods];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        tcp.write_all(&[0x05, 0xFF]).await?;
        return Ok(None);
    }
    // Select NO AUTHENTICATION REQUIRED (0x00)
    tcp.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1), CMD(1), RSV(1), ATYP(1), DST.ADDR, DST.PORT(2)
    let mut req_head = [0u8; 4];
    tcp.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        return Ok(None);
    }
    if req_head[2] != 0x00 {
        tcp.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }
    if req_head[1] != 0x01 {
        // Command not supported (only CONNECT = 0x01)
        tcp.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }

    let target_host = match req_head[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            tcp.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        },
        0x03 => {
            let mut len_buf = [0u8; 1];
            tcp.read_exact(&mut len_buf).await?;
            let domain_len = usize::from(len_buf[0]);
            if domain_len == 0 {
                tcp.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(None);
            }
            let mut domain = vec![0u8; domain_len];
            tcp.read_exact(&mut domain).await?;
            let Ok(host) = String::from_utf8(domain) else {
                tcp.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(None);
            };
            if host.contains('\0') || host.chars().any(char::is_whitespace) {
                tcp.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(None);
            }
            host
        },
        0x04 => {
            let mut octets = [0u8; 16];
            tcp.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        },
        _ => {
            // Address type not supported
            tcp.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(None);
        },
    };

    let mut port_buf = [0u8; 2];
    tcp.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);
    if target_port == 0 {
        tcp.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }

    if let Some(auth) = authorizer
        && !auth(&target_host, target_port)
    {
        // RFC 1928: 0x02 = connection not allowed by ruleset
        tcp.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }

    if *stop_rx.borrow() {
        return Ok(None);
    }

    let mut open_stop = stop_rx.clone();
    let channel = open_direct_tcpip_cancellable(
        Arc::clone(ssh_handle),
        target_host,
        target_port,
        peer.ip().to_string(),
        peer.port(),
        &mut open_stop,
    )
    .await;

    match channel {
        Some(ch) => Ok(Some(ch)),
        None => {
            if !*stop_rx.borrow() {
                // General SOCKS server failure
                tcp.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            }
            Ok(None)
        },
    }
}

pub(crate) fn lookup_remote_forward_target(
    map: &RemoteForwardMap,
    connected_address: &str,
    connected_port: u16,
) -> Option<(String, u16)> {
    let guard = map.lock().ok()?;
    if let Some(target) = guard.get(&(connected_address.to_owned(), connected_port)) {
        return Some(target.clone());
    }
    // Fallback match by port when server reports normalized bind address (e.g. "127.0.0.1" vs "localhost" or "")
    guard
        .iter()
        .find(|((bind_host, port), _)| {
            *port == connected_port
                && matches!(bind_host.as_str(), "" | "0.0.0.0" | "::" | "localhost" | "127.0.0.1" | "::1")
        })
        .map(|(_, target)| target.clone())
}
