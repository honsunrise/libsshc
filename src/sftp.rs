//! Pure-Rust SFTP subsystem operations and chunked resumable file transfers.

use std::io::SeekFrom;
use std::path::Path;
use std::time::Instant;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::error::{Result, SshError};
use crate::types::{SftpDirEntry, SftpFileKind, SftpStat, TransferOptions, TransferProgress, TransferResult};

const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const MIN_CHUNK_SIZE: usize = 1024;
const MAX_CHUNK_SIZE: usize = 1024 * 1024;

fn effective_chunk_size(opts: &TransferOptions) -> usize {
    let requested = opts.chunk_size.map(|v| v as usize).unwrap_or(DEFAULT_CHUNK_SIZE);
    requested.clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
}

fn convert_file_kind(ft: FileType) -> SftpFileKind {
    match ft {
        FileType::File => SftpFileKind::File,
        FileType::Dir => SftpFileKind::Directory,
        FileType::Symlink => SftpFileKind::Symlink,
        FileType::Other => SftpFileKind::Other,
    }
}

fn attrs_to_stat(path: String, attrs: &FileAttributes) -> SftpStat {
    SftpStat {
        path,
        kind: convert_file_kind(attrs.file_type()),
        size: attrs.size.unwrap_or(0),
        permissions: attrs.permissions,
        uid: attrs.uid,
        gid: attrs.gid,
        accessed_at: attrs.atime.map(u64::from),
        modified_at: attrs.mtime.map(u64::from),
    }
}

/// Queries remote path metadata over an active [`SftpSession`].
pub(crate) async fn stat(sftp: &SftpSession, path: &str) -> Result<SftpStat> {
    let attrs = sftp.metadata(path).await?;
    Ok(attrs_to_stat(path.to_owned(), &attrs))
}

/// Lists entries inside a remote directory over an active [`SftpSession`].
pub(crate) async fn list_dir(sftp: &SftpSession, path: &str) -> Result<Vec<SftpDirEntry>> {
    let read_dir = sftp.read_dir(path).await?;
    let mut entries = Vec::new();
    for entry in read_dir {
        let meta = entry.metadata();
        entries.push(SftpDirEntry {
            name: entry.file_name(),
            path: entry.path(),
            kind: convert_file_kind(entry.file_type()),
            size: meta.size.unwrap_or(0),
            permissions: meta.permissions,
            modified_at: meta.mtime.map(u64::from),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Creates a remote directory over an active [`SftpSession`].
pub(crate) async fn mkdir(sftp: &SftpSession, path: &str) -> Result<()> {
    sftp.create_dir(path).await?;
    Ok(())
}

/// Removes a remote file, symlink, or empty directory over an active [`SftpSession`].
pub(crate) async fn remove(sftp: &SftpSession, path: &str) -> Result<()> {
    match sftp.symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_dir() => {
            sftp.remove_dir(path).await?;
            Ok(())
        },
        Ok(_) => {
            sftp.remove_file(path).await?;
            Ok(())
        },
        Err(_) => {
            sftp.remove_file(path).await?;
            Ok(())
        },
    }
}

/// Renames a remote file or directory over an active [`SftpSession`].
pub(crate) async fn rename(sftp: &SftpSession, from: &str, to: &str) -> Result<()> {
    sftp.rename(from, to).await?;
    Ok(())
}

/// Reads an entire remote file into memory.
pub(crate) async fn read_file(sftp: &SftpSession, path: &str) -> Result<Vec<u8>> {
    Ok(sftp.read(path).await?)
}

/// Writes an entire byte slice to a remote file (creating or truncating it).
pub(crate) async fn write_file(sftp: &SftpSession, path: &str, data: &[u8]) -> Result<()> {
    sftp.write(path, data).await?;
    Ok(())
}

/// Streams a local file to a remote SFTP path with optional chunked resumption and progress callback.
pub(crate) async fn upload_file<F>(
    sftp: &SftpSession,
    local_path: &Path,
    remote_path: &str,
    options: &TransferOptions,
    mut on_progress: F,
) -> Result<TransferResult>
where
    F: FnMut(TransferProgress),
{
    let started = Instant::now();
    let local_meta = tokio::fs::metadata(local_path)
        .await
        .map_err(|err| SshError::Io(format!("stat local upload source '{}': {err}", local_path.display())))?;
    if !local_meta.is_file() {
        return Err(SshError::InvalidArgument(format!(
            "upload source '{}' is not a regular file",
            local_path.display()
        )));
    }
    let total_bytes = local_meta.len();
    let resume = options.resume.unwrap_or(false);
    let chunk_size = effective_chunk_size(options);

    let (resumed_from, remote_already_complete) = if resume {
        match sftp.metadata(remote_path).await {
            Ok(remote_meta) => {
                if remote_meta.file_type().is_dir() {
                    return Err(SshError::InvalidArgument(format!(
                        "remote upload destination '{remote_path}' is a directory"
                    )));
                }
                match remote_meta.size {
                    Some(remote_size) if remote_size == total_bytes => (remote_size, true),
                    Some(remote_size) if remote_size < total_bytes => (remote_size, false),
                    _ => (0, false),
                }
            },
            Err(russh_sftp::client::error::Error::Status(status))
                if status.status_code == StatusCode::NoSuchFile =>
            {
                (0, false)
            },
            Err(err) => return Err(err.into()),
        }
    } else {
        (0, false)
    };

    if resume && remote_already_complete {
        on_progress(TransferProgress {
            bytes_transferred: 0,
            completed_bytes: total_bytes,
            total_bytes,
            resumed_from,
        });
        return Ok(TransferResult {
            local_path: local_path.to_string_lossy().into_owned(),
            remote_path: remote_path.to_owned(),
            bytes_transferred: 0,
            total_bytes,
            resumed_from,
            chunks: 0,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }

    let mut local_file = tokio::fs::File::open(local_path).await?;
    let mut remote_file = if resumed_from > 0 {
        local_file.seek(SeekFrom::Start(resumed_from)).await?;
        let mut rf = sftp
            .open_with_flags(remote_path, OpenFlags::WRITE | OpenFlags::CREATE)
            .await?;
        rf.seek(SeekFrom::Start(resumed_from)).await?;
        rf
    } else {
        sftp.create(remote_path).await?
    };

    let mut buf = vec![0u8; chunk_size];
    let mut bytes_transferred = 0u64;
    let mut chunks = 0u64;

    loop {
        let n = local_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        remote_file.write_all(&buf[..n]).await?;
        bytes_transferred = bytes_transferred.saturating_add(n as u64);
        chunks = chunks.saturating_add(1);
        on_progress(TransferProgress {
            bytes_transferred,
            completed_bytes: resumed_from.saturating_add(bytes_transferred),
            total_bytes,
            resumed_from,
        });
    }

    remote_file.flush().await?;
    remote_file.close().await?;

    Ok(TransferResult {
        local_path: local_path.to_string_lossy().into_owned(),
        remote_path: remote_path.to_owned(),
        bytes_transferred,
        total_bytes,
        resumed_from,
        chunks,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Streams a remote SFTP file to a local path with optional chunked resumption and progress callback.
pub(crate) async fn download_file<F>(
    sftp: &SftpSession,
    remote_path: &str,
    local_path: &Path,
    options: &TransferOptions,
    mut on_progress: F,
) -> Result<TransferResult>
where
    F: FnMut(TransferProgress),
{
    let started = Instant::now();
    let remote_meta = sftp.metadata(remote_path).await?;
    if remote_meta.file_type().is_dir() {
        return Err(SshError::InvalidArgument(format!(
            "remote download source '{remote_path}' is a directory"
        )));
    }
    let known_total_bytes = remote_meta.size;
    let resume = options.resume.unwrap_or(false);
    let chunk_size = effective_chunk_size(options);

    if let Some(parent) = local_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }

    let (resumed_from, local_already_complete) = if resume {
        if let Some(remote_total) = known_total_bytes {
            match tokio::fs::metadata(local_path).await {
                Ok(local_meta) if local_meta.is_file() && local_meta.len() == remote_total => {
                    (local_meta.len(), true)
                },
                Ok(local_meta) if local_meta.is_file() && local_meta.len() < remote_total => {
                    (local_meta.len(), false)
                },
                _ => (0, false),
            }
        } else {
            (0, false)
        }
    } else {
        (0, false)
    };

    if resume && local_already_complete {
        let total_bytes = known_total_bytes.unwrap_or(resumed_from);
        on_progress(TransferProgress {
            bytes_transferred: 0,
            completed_bytes: total_bytes,
            total_bytes,
            resumed_from,
        });
        return Ok(TransferResult {
            local_path: local_path.to_string_lossy().into_owned(),
            remote_path: remote_path.to_owned(),
            bytes_transferred: 0,
            total_bytes,
            resumed_from,
            chunks: 0,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }

    let mut remote_file = sftp.open(remote_path).await?;
    let mut local_file = if resumed_from > 0 {
        remote_file.seek(SeekFrom::Start(resumed_from)).await?;
        let mut lf = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(local_path)
            .await?;
        lf.seek(SeekFrom::Start(resumed_from)).await?;
        lf
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(local_path)
            .await?
    };

    let mut buf = vec![0u8; chunk_size];
    let mut bytes_transferred = 0u64;
    let mut chunks = 0u64;

    loop {
        let n = remote_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        local_file.write_all(&buf[..n]).await?;
        bytes_transferred = bytes_transferred.saturating_add(n as u64);
        chunks = chunks.saturating_add(1);
        let completed_bytes = resumed_from.saturating_add(bytes_transferred);
        on_progress(TransferProgress {
            bytes_transferred,
            completed_bytes,
            total_bytes: known_total_bytes.unwrap_or(completed_bytes),
            resumed_from,
        });
    }

    local_file.flush().await?;
    remote_file.close().await?;

    let final_total = known_total_bytes.unwrap_or_else(|| resumed_from.saturating_add(bytes_transferred));

    Ok(TransferResult {
        local_path: local_path.to_string_lossy().into_owned(),
        remote_path: remote_path.to_owned(),
        bytes_transferred,
        total_bytes: final_total,
        resumed_from,
        chunks,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}
