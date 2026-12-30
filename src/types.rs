//! Serializable data types shared by `libsshc` and the optional `nsh` bindings.

use serde::{Deserialize, Serialize};

/// Engine metadata describing `libsshc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EngineInfo {
    /// Engine crate name.
    pub name: String,
    /// Engine version string.
    pub version: String,
    /// Supported SSH protocol version.
    pub protocol: String,
    /// Whether the engine operates purely in Rust without OpenSSL or an external `ssh` binary.
    pub pure_rust: bool,
    /// Enabled capabilities list.
    pub features: Vec<String>,
}

/// Host key verification policy for SSH connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum HostKeyPolicy {
    /// Require an exact match in `known_hosts`; reject unknown or mismatched keys.
    #[default]
    Strict,
    /// Accept unknown hosts on first connection and append them to `known_hosts`; reject mismatches.
    AcceptNew,
    /// Skip `known_hosts` verification (insecure; intended for isolated testing only).
    Insecure,
}

/// Result of checking a server host key against `known_hosts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum HostKeyStatus {
    /// Host key matched an existing `known_hosts` entry.
    Matched,
    /// Host key was unknown and added under [`HostKeyPolicy::AcceptNew`].
    Added,
    /// Host key was accepted without verification under [`HostKeyPolicy::Insecure`].
    Unverified,
    /// Host key differed from an existing `known_hosts` entry.
    Mismatch,
    /// Host key was not present in `known_hosts`.
    Unknown,
    /// Host key matched a `@revoked` entry.
    Revoked,
}

/// Information about a verified server host key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct HostKeyInfo {
    /// Remote hostname.
    pub host: String,
    /// Remote TCP port.
    pub port: u16,
    /// SSH public key algorithm name (e.g. `ssh-ed25519`).
    pub algorithm: String,
    /// OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint_sha256: String,
    /// Base64-encoded wire-format public key blob.
    pub public_key_base64: String,
    /// Verification outcome status.
    pub status: HostKeyStatus,
}

/// Parsed OpenSSH `known_hosts` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct KnownHostEntry {
    /// Line number (1-based) in the source file.
    pub line_number: u32,
    /// Optional OpenSSH marker (`@cert-authority` or `@revoked`).
    pub marker: Option<String>,
    /// Hostname patterns (may include wildcards, `!negations`, `[host]:port`, or `|1|...` hashes).
    pub patterns: Vec<String>,
    /// SSH key algorithm name (e.g. `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`).
    pub key_type: String,
    /// Base64-encoded public key blob.
    pub key_base64: String,
    /// SHA-256 fingerprint (`SHA256:...`) computed from the key blob.
    pub fingerprint_sha256: String,
    /// Optional trailing comment.
    pub comment: Option<String>,
}

/// Authentication mechanism selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum AuthMethod {
    /// Password authentication (with automatic keyboard-interactive fallback when enabled).
    Password,
    /// Public key authentication using an inline PEM/OpenSSH private key string.
    PrivateKey,
    /// Public key authentication loading a private key from a local file path.
    PrivateKeyFile,
    /// Explicit keyboard-interactive authentication.
    KeyboardInteractive,
}

/// SSH authentication parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct SshAuthConfig {
    /// Authentication method to use.
    pub method: AuthMethod,
    /// Password for [`AuthMethod::Password`] or default response for keyboard-interactive fallback.
    pub password: Option<String>,
    /// Inline PEM or OpenSSH private key contents for [`AuthMethod::PrivateKey`].
    pub private_key_pem: Option<String>,
    /// Local path to a private key file for [`AuthMethod::PrivateKeyFile`].
    pub private_key_path: Option<String>,
    /// Optional passphrase for decrypting an encrypted private key.
    pub passphrase: Option<String>,
    /// Ordered answers to keyboard-interactive prompts.
    pub responses: Option<Vec<String>>,
    /// Whether password auth should automatically fall back to keyboard-interactive (default: `true`).
    pub keyboard_interactive_fallback: Option<bool>,
}

impl SshAuthConfig {
    /// Creates a password authentication configuration (with keyboard-interactive fallback enabled).
    pub fn password(password: impl Into<String>) -> Self {
        Self {
            method: AuthMethod::Password,
            password: Some(password.into()),
            private_key_pem: None,
            private_key_path: None,
            passphrase: None,
            responses: None,
            keyboard_interactive_fallback: Some(true),
        }
    }

    /// Creates an inline private key authentication configuration.
    pub fn private_key_pem(pem: impl Into<String>, passphrase: Option<String>) -> Self {
        Self {
            method: AuthMethod::PrivateKey,
            password: None,
            private_key_pem: Some(pem.into()),
            private_key_path: None,
            passphrase,
            responses: None,
            keyboard_interactive_fallback: None,
        }
    }

    /// Creates a file-backed private key authentication configuration.
    pub fn private_key_file(path: impl Into<String>, passphrase: Option<String>) -> Self {
        Self {
            method: AuthMethod::PrivateKeyFile,
            password: None,
            private_key_pem: None,
            private_key_path: Some(path.into()),
            passphrase,
            responses: None,
            keyboard_interactive_fallback: None,
        }
    }

    /// Creates an explicit keyboard-interactive authentication configuration.
    pub fn keyboard_interactive(responses: Vec<String>) -> Self {
        Self {
            method: AuthMethod::KeyboardInteractive,
            password: None,
            private_key_pem: None,
            private_key_path: None,
            passphrase: None,
            responses: Some(responses),
            keyboard_interactive_fallback: None,
        }
    }
}

/// Configuration for a single intermediate `ProxyJump` bastion hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct JumpHostConfig {
    /// Jump host hostname or IP address.
    pub host: String,
    /// Jump host SSH port (default: `22`).
    pub port: Option<u16>,
    /// Username on the jump host.
    pub username: String,
    /// Authentication settings for the jump host.
    pub auth: SshAuthConfig,
    /// Host key policy for the jump host (default: [`HostKeyPolicy::Strict`]).
    pub host_key_policy: Option<HostKeyPolicy>,
    /// Optional `known_hosts` path for the jump host.
    pub known_hosts_path: Option<String>,
    /// Connection timeout in milliseconds for this hop.
    pub connect_timeout_ms: Option<u32>,
}

/// Connection parameters for [`crate::SshSession::connect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct SshConnectOptions {
    /// Target hostname or IP address.
    pub host: String,
    /// Target SSH port (default: `22`).
    pub port: Option<u16>,
    /// Remote SSH username.
    pub username: String,
    /// Authentication configuration.
    pub auth: SshAuthConfig,
    /// Host key verification policy (default: [`HostKeyPolicy::Strict`]).
    pub host_key_policy: Option<HostKeyPolicy>,
    /// Optional custom `known_hosts` file path (defaults to `~/.ssh/known_hosts` when needed).
    pub known_hosts_path: Option<String>,
    /// Connection timeout in milliseconds (default: `15000`).
    pub connect_timeout_ms: Option<u32>,
    /// Optional keepalive interval in seconds (`ServerAliveInterval`).
    pub keepalive_interval_secs: Option<u32>,
    /// Maximum missed keepalives before disconnecting (default: `3`).
    pub keepalive_max: Option<u32>,
    /// Ordered list of intermediate `ProxyJump` bastion hops (outermost first).
    pub jump_hosts: Option<Vec<JumpHostConfig>>,
}

/// Summary metadata for an active SSH session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct SessionInfo {
    /// Connected target hostname.
    pub host: String,
    /// Connected target port.
    pub port: u16,
    /// Authenticated username.
    pub username: String,
    /// Verified server host key metadata.
    pub host_key: HostKeyInfo,
    /// Whether the underlying SSH transport is currently connected.
    pub connected: bool,
    /// Number of intermediate `ProxyJump` hops used to reach the target.
    pub jump_count: u32,
}

/// Resolved host settings derived from an OpenSSH `config` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ResolvedHostConfig {
    /// Original host alias queried.
    pub alias: String,
    /// Effective target hostname (`HostName`, or `alias` if unspecified).
    pub host_name: String,
    /// Effective username (`User`), if configured.
    pub user: Option<String>,
    /// Effective SSH TCP port (`Port`, default `22`).
    pub port: u16,
    /// Accumulated `IdentityFile` paths in priority order (with `~` expanded when possible).
    pub identity_files: Vec<String>,
    /// Raw `ProxyJump` directive value, if configured.
    pub proxy_jump: Option<String>,
    /// Whether `ForwardAgent` is enabled.
    pub forward_agent: bool,
    /// Optional `ServerAliveInterval` in seconds.
    pub server_alive_interval: Option<u32>,
    /// Optional `ConnectTimeout` in seconds.
    pub connect_timeout: Option<u32>,
}

/// Parsed hop from a `ProxyJump` specification (`[user@]host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ProxyJumpHop {
    /// Optional username prefix before `@`.
    pub user: Option<String>,
    /// Bastion hostname or IP address.
    pub host: String,
    /// Bastion SSH port (default `22`).
    pub port: u16,
}

/// Environment variable pair passed to an SSH `exec` or `shell` channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EnvVar {
    /// Variable name.
    pub name: String,
    /// Variable value.
    pub value: String,
}

/// Options for one-shot remote command execution (`exec`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ExecOptions {
    /// Optional timeout in milliseconds. When exceeded, returns `timed_out: true` with partial output.
    pub timeout_ms: Option<u32>,
    /// Optional environment variables sent via `set_env`.
    pub env: Option<Vec<EnvVar>>,
    /// Whether to allocate a pseudo-terminal before executing the command.
    pub pty: Option<bool>,
    /// PTY terminal type when `pty` is `true` (default: `"xterm-256color"`).
    pub term: Option<String>,
    /// PTY width in columns when `pty` is `true` (default: `80`).
    pub cols: Option<u32>,
    /// PTY height in rows when `pty` is `true` (default: `24`).
    pub rows: Option<u32>,
}

/// Result of executing a remote command over SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ExecResult {
    /// Captured standard output (UTF-8 lossy).
    pub stdout: String,
    /// Captured standard error (UTF-8 lossy).
    pub stderr: String,
    /// Remote process exit code, if reported by the server.
    pub exit_code: Option<i32>,
    /// Remote termination signal name, if terminated by signal.
    pub signal: Option<String>,
    /// Whether execution stopped because `timeout_ms` elapsed.
    pub timed_out: bool,
    /// Total elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Options for opening an interactive PTY shell session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ShellOptions {
    /// Terminal type reported in `pty-req` (default: `"xterm-256color"`).
    pub term: Option<String>,
    /// Initial terminal width in columns (default: `80`).
    pub cols: Option<u32>,
    /// Initial terminal height in rows (default: `24`).
    pub rows: Option<u32>,
    /// Optional environment variables sent via `set_env`.
    pub env: Option<Vec<EnvVar>>,
}

/// Kind of event received from an interactive PTY shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum ShellEventKind {
    /// Standard output chunk from the PTY or shell channel.
    Stdout,
    /// Extended stderr chunk from the shell channel.
    Stderr,
    /// Remote process reported an exit status.
    Exit,
    /// Remote shell channel reached EOF or closed.
    Eof,
}

/// Event emitted by an interactive PTY shell session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ShellEvent {
    /// Event discriminator.
    pub kind: ShellEventKind,
    /// UTF-8 payload for `Stdout`/`Stderr` events (empty for `Exit`/`Eof`).
    pub data: String,
    /// Exit code when `kind` is [`ShellEventKind::Exit`].
    pub exit_code: Option<i32>,
}

/// Remote SFTP entry kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum SftpFileKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Special or unknown file type.
    Other,
}

/// Metadata for a remote SFTP path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct SftpStat {
    /// Queried remote path.
    pub path: String,
    /// Entry kind.
    pub kind: SftpFileKind,
    /// File size in bytes.
    pub size: u64,
    /// POSIX mode bits, if provided by the server.
    pub permissions: Option<u32>,
    /// Numeric owner UID, if provided.
    pub uid: Option<u32>,
    /// Numeric owner GID, if provided.
    pub gid: Option<u32>,
    /// Last access timestamp (Unix seconds), if provided.
    pub accessed_at: Option<u64>,
    /// Last modification timestamp (Unix seconds), if provided.
    pub modified_at: Option<u64>,
}

/// Directory listing entry returned by SFTP `read_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct SftpDirEntry {
    /// Base filename inside the directory.
    pub name: String,
    /// Joined remote path.
    pub path: String,
    /// Entry kind.
    pub kind: SftpFileKind,
    /// Size in bytes.
    pub size: u64,
    /// POSIX mode bits, if provided.
    pub permissions: Option<u32>,
    /// Last modification timestamp (Unix seconds), if provided.
    pub modified_at: Option<u64>,
}

/// Options controlling chunked SFTP file uploads and downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct TransferOptions {
    /// Resume from existing destination byte offset when possible (default: `false`).
    pub resume: Option<bool>,
    /// Streaming chunk size in bytes (default: `65536`, clamped to `1024..=1048576`).
    pub chunk_size: Option<u32>,
}

/// Incremental progress update reported during chunked SFTP transfers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct TransferProgress {
    /// Bytes written during this transfer invocation (excluding already-present resumed prefix).
    pub bytes_transferred: u64,
    /// Current total completed byte offset (`resumed_from + bytes_transferred`).
    pub completed_bytes: u64,
    /// Total source file size in bytes.
    pub total_bytes: u64,
    /// Starting byte offset when resumed (`0` for fresh transfer).
    pub resumed_from: u64,
}

/// Final summary returned when a chunked SFTP upload or download completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct TransferResult {
    /// Local filesystem path.
    pub local_path: String,
    /// Remote SFTP path.
    pub remote_path: String,
    /// Number of bytes transferred in this call.
    pub bytes_transferred: u64,
    /// Total file size in bytes.
    pub total_bytes: u64,
    /// Byte offset resumed from (`0` if started from the beginning).
    pub resumed_from: u64,
    /// Number of chunks written.
    pub chunks: u64,
    /// Elapsed duration in milliseconds.
    pub duration_ms: u64,
}

/// Type of SSH port forwarding tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
pub enum ForwardKind {
    /// Local port forward (`ssh -L`): local listener -> remote `direct-tcpip`.
    Local,
    /// Remote port forward (`ssh -R`): remote listener -> local TCP target.
    Remote,
    /// Dynamic SOCKS5 proxy (`ssh -D`): local RFC 1928 server -> remote `direct-tcpip`.
    DynamicSocks5,
}

/// Metadata describing an active or stopped port forward tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ForwardInfo {
    /// Unique identifier for the forward handle.
    pub id: String,
    /// Forwarding mode.
    pub kind: ForwardKind,
    /// Listening bind host.
    pub bind_host: String,
    /// Effective listening bind port (resolved when `0` was requested).
    pub bind_port: u16,
    /// Target host (for `Local` and `Remote` forwards; `None` for `DynamicSocks5`).
    pub target_host: Option<String>,
    /// Target port (for `Local` and `Remote` forwards; `None` for `DynamicSocks5`).
    pub target_port: Option<u16>,
    /// Whether the tunnel is currently active.
    pub active: bool,
}
