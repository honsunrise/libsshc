//! Pure-Rust SSH private key loading and user authentication helpers.

use std::path::Path;
use std::sync::Arc;

use russh::client::{AuthResult, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};

use crate::error::{Result, SshError};
use crate::types::{AuthMethod, SshAuthConfig};

/// Decodes a PEM or OpenSSH private key string (Ed25519, ECDSA, or RSA) with optional passphrase.
pub fn decode_private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    decode_secret_key(pem, passphrase).map_err(|err| SshError::Key(err.to_string()))
}

/// Loads a private key file from disk with optional passphrase.
pub fn load_private_key_file(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey> {
    load_secret_key(path, passphrase)
        .map_err(|err| SshError::Key(format!("load private key '{}': {err}", path.display())))
}

/// Authenticates an established SSH [`Handle`] using the supplied [`SshAuthConfig`].
pub async fn authenticate_handle<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    auth: &SshAuthConfig,
) -> Result<()> {
    if username.is_empty() {
        return Err(SshError::InvalidArgument("SSH username must not be empty".to_owned()));
    }

    match auth.method {
        AuthMethod::Password => {
            let password = auth.password.as_deref().ok_or_else(|| {
                SshError::InvalidArgument("password authentication requires `auth.password`".to_owned())
            })?;
            let result = handle
                .authenticate_password(username, password)
                .await
                .map_err(|err| SshError::Authentication(err.to_string()))?;
            if result.success() {
                return Ok(());
            }

            let allow_fallback = auth.keyboard_interactive_fallback.unwrap_or(true);
            if allow_fallback {
                let fallback_responses = auth
                    .responses
                    .clone()
                    .unwrap_or_else(|| vec![password.to_owned()]);
                if authenticate_keyboard_interactive(handle, username, &fallback_responses)
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
            }

            Err(SshError::Authentication(format!(
                "password authentication rejected for user '{username}'"
            )))
        },
        AuthMethod::PrivateKey => {
            let pem = auth.private_key_pem.as_deref().ok_or_else(|| {
                SshError::InvalidArgument(
                    "privateKey authentication requires `auth.privateKeyPem`".to_owned(),
                )
            })?;
            let key = decode_private_key(pem, auth.passphrase.as_deref())?;
            authenticate_with_private_key(handle, username, key).await
        },
        AuthMethod::PrivateKeyFile => {
            let path = auth.private_key_path.as_deref().ok_or_else(|| {
                SshError::InvalidArgument(
                    "privateKeyFile authentication requires `auth.privateKeyPath`".to_owned(),
                )
            })?;
            let key = load_private_key_file(Path::new(path), auth.passphrase.as_deref())?;
            authenticate_with_private_key(handle, username, key).await
        },
        AuthMethod::KeyboardInteractive => {
            let responses = match (&auth.responses, &auth.password) {
                (Some(list), _) => list.clone(),
                (None, Some(pw)) => vec![pw.clone()],
                (None, None) => Vec::new(),
            };
            authenticate_keyboard_interactive(handle, username, &responses).await
        },
    }
}

async fn authenticate_with_private_key<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    key: PrivateKey,
) -> Result<()> {
    let rsa_hash = if key.algorithm().is_rsa() {
        handle
            .best_supported_rsa_hash()
            .await
            .map_err(|err| SshError::Authentication(err.to_string()))?
            .flatten()
    } else {
        None
    };

    let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
    let result: AuthResult = handle
        .authenticate_publickey(username, key_with_alg)
        .await
        .map_err(|err| SshError::Authentication(err.to_string()))?;

    if result.success() {
        Ok(())
    } else {
        Err(SshError::Authentication(format!(
            "public key authentication rejected for user '{username}'"
        )))
    }
}

async fn authenticate_keyboard_interactive<H: Handler>(
    handle: &mut Handle<H>,
    username: &str,
    responses: &[String],
) -> Result<()> {
    let mut state = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await
        .map_err(|err| SshError::Authentication(err.to_string()))?;

    let mut cursor = 0usize;
    for _ in 0..8 {
        match state {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                return Err(SshError::Authentication(format!(
                    "keyboard-interactive authentication rejected for user '{username}'"
                )));
            },
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let mut answers = Vec::with_capacity(prompts.len());
                for _ in 0..prompts.len() {
                    let answer = responses
                        .get(cursor)
                        .or_else(|| responses.last())
                        .cloned()
                        .unwrap_or_default();
                    cursor = cursor.saturating_add(1);
                    answers.push(answer);
                }
                state = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|err| SshError::Authentication(err.to_string()))?;
            },
        }
    }

    Err(SshError::Authentication(
        "keyboard-interactive authentication exceeded maximum prompt rounds".to_owned(),
    ))
}
