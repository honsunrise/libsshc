//! Shared Tokio runtime helper so `libsshc` works seamlessly inside both Tokio executors and
//! non-Tokio async runtimes (such as Native Shell's JS component executor).

use std::future::Future;
use std::sync::OnceLock;

use crate::error::{Result, SshError};

static SHARED_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn build_shared_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("libsshc-tokio")
        .build()
}

/// Returns a [`tokio::runtime::Handle`] to the active Tokio runtime if one is entered on the
/// current thread, or initializes and returns a shared multi-threaded Tokio runtime otherwise.
pub fn runtime_handle() -> Result<tokio::runtime::Handle> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return Ok(handle);
    }
    let rt = if let Some(existing) = SHARED_RUNTIME.get() {
        existing
    } else {
        let built = build_shared_runtime()
            .map_err(|err| SshError::Io(format!("initialize async ssh runtime: {err}")))?;
        let _ = SHARED_RUNTIME.set(built);
        SHARED_RUNTIME
            .get()
            .ok_or_else(|| SshError::Io("shared async ssh runtime unavailable".to_owned()))?
    };
    Ok(rt.handle().clone())
}

/// Executes a Tokio-dependent future on the current Tokio runtime if available, or spawns it on
/// the provided `handle` (or the shared runtime) when called from a non-Tokio executor.
pub async fn run_on_handle<F, T>(handle: &tokio::runtime::Handle, future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        return future.await;
    }
    handle
        .spawn(future)
        .await
        .map_err(|err| SshError::Io(format!("ssh runtime task failed: {err}")))?
}

/// Executes a Tokio-dependent future using [`runtime_handle`].
pub async fn run_on_tokio<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        return future.await;
    }
    let handle = runtime_handle()?;
    handle
        .spawn(future)
        .await
        .map_err(|err| SshError::Io(format!("ssh runtime task failed: {err}")))?
}
