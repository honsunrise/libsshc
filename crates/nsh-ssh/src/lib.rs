//! Native Shell (`nshm`) pure-Rust SSHv2, SFTP, interactive PTY shell, and port-forwarding module
//! backed by [`libsshc`].
//!
//! `nsh-ssh` re-exports the pure-Rust [`libsshc`] engine and exposes `Ssh`, `SshSession`,
//! `SshShell`, and `PortForwardHandle` under `"nsh-ssh"` with Native Shell capability sandbox
//! enforcement (`capabilities.network.sockets`, `capabilities.fs.read`, `capabilities.fs.write`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "nsh")]
pub mod nsh_api;

pub use libsshc::{
    AuthMethod, EngineInfo, EnvVar, ExecOptions, ExecResult, ForwardInfo, ForwardKind, HostKeyInfo,
    HostKeyPolicy, HostKeyStatus, JumpHostConfig, KnownHostEntry, KnownHostsStore, PortForwardHandle,
    ProxyJumpHop, ResolvedHostConfig, Result, SessionInfo, SftpDirEntry, SftpFileKind, SftpStat, ShellEvent,
    ShellEventKind, ShellOptions, Socks5Authorizer, SshAuthConfig, SshConfig, SshConnectOptions, SshError,
    SshSession, SshShell, TransferOptions, TransferProgress, TransferResult, append_known_host,
    decode_private_key, default_known_hosts_path, default_ssh_config_path, engine_info,
    fingerprint_sha256_from_base64, fingerprint_sha256_from_blob, format_known_host_pattern,
    load_private_key_file, parse_proxy_jump_spec, resolve_host_config, resolve_host_config_from_str,
    run_on_handle, run_on_tokio, runtime_handle, verify_host_key,
};
#[cfg(feature = "nsh")]
pub use nsh_api::{
    PortForwardHandle as NshPortForwardHandle, Ssh, SshSession as NshSshSession, SshShell as NshSshShell,
    authorize_file_access, authorize_network_access,
};

/// Native Shell (`nshm`) entry point exporting `Ssh`, `SshSession`, `SshShell`, and
/// `PortForwardHandle` under `"nsh-ssh"`.
#[cfg(feature = "nsh")]
#[nsh_core::element::native_module("nsh-ssh")]
fn native(registry: &mut nsh_core::element::Registry) {
    registry
        .module::<nsh_api::Ssh>()
        .class::<nsh_api::SshSession>()
        .class::<nsh_api::SshShell>()
        .class::<nsh_api::PortForwardHandle>();
}
