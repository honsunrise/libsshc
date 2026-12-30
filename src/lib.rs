//! Pure-Rust SSHv2, SFTP, interactive PTY shell, `known_hosts`, `~/.ssh/config`, `ProxyJump`,
//! and port-forwarding engine (`libsshc`).
//!
//! Zero OpenSSL and zero external `ssh` binary dependencies. Enable the optional `nsh` feature to
//! derive Native Shell `JsObject`/`PropEnum` bindings on all public data structures.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod auth;
pub mod client;
pub mod config;
pub mod error;
pub mod forward;
pub mod known_hosts;
pub mod runtime;
pub mod sftp;
pub mod types;

pub use auth::{decode_private_key, load_private_key_file};
pub use client::{SshSession, SshShell};
pub use config::{
    SshConfig, default_ssh_config_path, parse_proxy_jump_spec, resolve_host_config,
    resolve_host_config_from_str,
};
pub use error::{Result, SshError};
pub use forward::{PortForwardHandle, Socks5Authorizer};
pub use known_hosts::{
    KnownHostsStore, append_known_host, default_known_hosts_path, fingerprint_sha256_from_base64,
    fingerprint_sha256_from_blob, format_known_host_pattern, verify_host_key,
};
pub use runtime::{run_on_handle, run_on_tokio, runtime_handle};
pub use types::{
    AuthMethod, EngineInfo, EnvVar, ExecOptions, ExecResult, ForwardInfo, ForwardKind, HostKeyInfo,
    HostKeyPolicy, HostKeyStatus, JumpHostConfig, KnownHostEntry, ProxyJumpHop, ResolvedHostConfig,
    SessionInfo, SftpDirEntry, SftpFileKind, SftpStat, ShellEvent, ShellEventKind, ShellOptions,
    SshAuthConfig, SshConnectOptions, TransferOptions, TransferProgress, TransferResult,
};

/// Returns metadata describing the embedded pure-Rust SSHv2 engine.
pub fn engine_info() -> EngineInfo {
    EngineInfo {
        name: "libsshc".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol: "SSH-2.0".to_owned(),
        pure_rust: true,
        features: vec![
            "sshv2".to_owned(),
            "sftp".to_owned(),
            "resumable-transfer".to_owned(),
            "pty-shell".to_owned(),
            "known-hosts".to_owned(),
            "ssh-config".to_owned(),
            "proxy-jump".to_owned(),
            "local-forward".to_owned(),
            "remote-forward".to_owned(),
            "socks5".to_owned(),
        ],
    }
}
