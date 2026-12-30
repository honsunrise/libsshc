//! Error types for the pure-Rust `libsshc` SSHv2 engine.

use thiserror::Error;

/// Result alias using [`SshError`].
pub type Result<T> = std::result::Result<T, SshError>;

/// Errors returned by `libsshc` operations.
#[derive(Debug, Error)]
pub enum SshError {
    /// Invalid caller input or malformed configuration.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Access denied by host sandbox or capability policy.
    #[error("{message}")]
    AccessDenied {
        /// Human-readable refusal description.
        message: String,
        /// Required capability name (e.g. `"network"`, `"fs.read"`, `"fs.write"`).
        capability: String,
        /// Target resource that failed authorization.
        target: String,
    },

    /// TCP connection or transport setup failed.
    #[error("connection error: {0}")]
    Connection(String),

    /// SSH host key verification rejected the peer key.
    #[error("host key verification failed for {host}:{port}: {reason}")]
    HostKeyRejected {
        /// Remote hostname.
        host: String,
        /// Remote port.
        port: u16,
        /// SHA-256 fingerprint of the presented key.
        fingerprint_sha256: String,
        /// Reason for rejection.
        reason: String,
    },

    /// SSH authentication failed.
    #[error("authentication failed: {0}")]
    Authentication(String),

    /// Private key parsing or decryption failed.
    #[error("key error: {0}")]
    Key(String),

    /// SSH protocol or channel operation error.
    #[error("ssh protocol error: {0}")]
    Protocol(String),

    /// SFTP subsystem operation error.
    #[error("sftp error: {0}")]
    Sftp(String),

    /// Port forwarding or SOCKS5 proxy error.
    #[error("port forward error: {0}")]
    Forward(String),

    /// Operation exceeded its configured timeout.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// Local filesystem or network I/O error.
    #[error("io error: {0}")]
    Io(String),

    /// Session or shell handle is already closed.
    #[error("session closed: {0}")]
    Closed(String),
}

impl From<std::io::Error> for SshError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<russh::Error> for SshError {
    fn from(err: russh::Error) -> Self {
        Self::Protocol(err.to_string())
    }
}

impl From<russh_sftp::client::error::Error> for SshError {
    fn from(err: russh_sftp::client::error::Error) -> Self {
        Self::Sftp(err.to_string())
    }
}

#[cfg(feature = "nsh")]
impl From<SshError> for nsh_core::element::JsError {
    fn from(err: SshError) -> Self {
        match err {
            SshError::AccessDenied {
                message,
                capability,
                target,
            } => Self::access_denied(message, &capability, target),
            SshError::InvalidArgument(msg) => Self::Type(msg).with_code("ERR_INVALID_ARG_VALUE"),
            SshError::Timeout(msg) => Self::Error(msg).with_code("ETIMEDOUT"),
            SshError::HostKeyRejected { .. } => {
                Self::Error(err.to_string()).with_code("SSH_HOST_KEY_REJECTED")
            },
            SshError::Authentication(msg) => Self::Error(msg).with_code("SSH_AUTH_FAILED"),
            SshError::Key(msg) => Self::Error(msg).with_code("SSH_KEY_ERROR"),
            SshError::Sftp(msg) => Self::Error(msg).with_code("SFTP_ERROR"),
            SshError::Forward(msg) => Self::Error(msg).with_code("SSH_FORWARD_ERROR"),
            SshError::Closed(msg) => Self::Error(msg).with_code("SSH_SESSION_CLOSED"),
            SshError::Connection(msg) => Self::Error(msg).with_code("SSH_CONNECTION_FAILED"),
            SshError::Protocol(msg) => Self::Error(msg).with_code("SSH_PROTOCOL_ERROR"),
            SshError::Io(msg) => Self::Error(msg).with_code("EIO"),
        }
    }
}
