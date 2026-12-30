//! Pure-Rust OpenSSH `known_hosts` parser, host-pattern matcher, SHA-256 fingerprint calculator,
//! and append writer.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{Result, SshError};
use crate::types::{HostKeyInfo, HostKeyPolicy, HostKeyStatus, KnownHostEntry};

type HmacSha1 = Hmac<Sha1>;

static KNOWN_HOSTS_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Returns the default user `known_hosts` path (`~/.ssh/known_hosts`), if a home directory is set.
pub fn default_known_hosts_path() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh").join("known_hosts"))
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    None
}

/// Computes the OpenSSH SHA-256 fingerprint (`SHA256:<base64-no-pad>`) of a raw wire-format key blob.
pub fn fingerprint_sha256_from_blob(key_blob: &[u8]) -> String {
    let digest = Sha256::digest(key_blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Computes the OpenSSH SHA-256 fingerprint from a base64-encoded public key blob.
pub fn fingerprint_sha256_from_base64(key_base64: &str) -> Result<String> {
    let blob = STANDARD
        .decode(key_base64.trim())
        .map_err(|err| SshError::Key(format!("invalid base64 public key: {err}")))?;
    Ok(fingerprint_sha256_from_blob(&blob))
}

/// Formats a host/port token in OpenSSH `known_hosts` notation (`host` for port 22, `[host]:port` otherwise).
pub fn format_known_host_pattern(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(['[', ']']);
    if port == 22 && !clean.contains(':') {
        clean.to_owned()
    } else if port == 22 {
        format!("[{clean}]:22")
    } else {
        format!("[{clean}]:{port}")
    }
}

/// Parsed in-memory OpenSSH `known_hosts` database.
#[derive(Debug, Clone, Default)]
pub struct KnownHostsStore {
    entries: Vec<KnownHostEntry>,
}

impl KnownHostsStore {
    /// Parses OpenSSH `known_hosts` text into a [`KnownHostsStore`].
    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(entry) = parse_known_hosts_line((idx + 1) as u32, line) {
                entries.push(entry);
            }
        }
        Self { entries }
    }

    /// Loads a `known_hosts` file from disk. Missing files yield an empty store.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(SshError::Io(format!("read known_hosts '{}': {err}", path.display()))),
        }
    }

    /// Returns all parsed entries.
    pub fn entries(&self) -> &[KnownHostEntry] {
        &self.entries
    }

    /// Checks a presented `(key_type, key_base64)` for `(host, port)` against stored entries.
    pub fn check(&self, host: &str, port: u16, key_type: &str, key_base64: &str) -> HostKeyStatus {
        let mut saw_host_match = false;
        let mut matched_key = false;

        for entry in &self.entries {
            if !patterns_match_host(&entry.patterns, host, port) {
                continue;
            }
            if entry.marker.as_deref() == Some("@revoked") {
                if entry.key_type == key_type && entry.key_base64 == key_base64 {
                    return HostKeyStatus::Revoked;
                }
                continue;
            }
            if entry.marker.as_deref() == Some("@cert-authority") {
                continue;
            }
            saw_host_match = true;
            if entry.key_type == key_type && entry.key_base64 == key_base64 {
                matched_key = true;
            }
        }

        if matched_key {
            HostKeyStatus::Matched
        } else if saw_host_match {
            HostKeyStatus::Mismatch
        } else {
            HostKeyStatus::Unknown
        }
    }
}

/// Appends a new host key entry to `known_hosts` at `path`, creating parent directories if needed.
pub fn append_known_host(
    path: &Path,
    host: &str,
    port: u16,
    key_type: &str,
    key_base64: &str,
    comment: Option<&str>,
) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            SshError::Io(format!("create known_hosts directory '{}': {err}", parent.display()))
        })?;
    }

    let needs_leading_newline = match fs::metadata(path) {
        Ok(meta) if meta.len() > 0 => {
            let existing = fs::read(path).unwrap_or_default();
            !existing.ends_with(b"\n")
        },
        _ => false,
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| SshError::Io(format!("open known_hosts '{}': {err}", path.display())))?;

    let pattern = format_known_host_pattern(host, port);
    if needs_leading_newline {
        file.write_all(b"\n")?;
    }
    match comment.map(str::trim).filter(|c| !c.is_empty()) {
        Some(note) => writeln!(file, "{pattern} {key_type} {key_base64} {note}")?,
        None => writeln!(file, "{pattern} {key_type} {key_base64}")?,
    }
    file.flush()?;
    Ok(())
}

/// Evaluates a server host key against `policy` and optional `known_hosts_path`, appending the key
/// when `policy == HostKeyPolicy::AcceptNew` and the host is previously unknown.
pub fn verify_host_key(
    host: &str,
    port: u16,
    algorithm: &str,
    key_base64: &str,
    policy: HostKeyPolicy,
    known_hosts_path: Option<&Path>,
) -> Result<HostKeyInfo> {
    let fingerprint_sha256 = fingerprint_sha256_from_base64(key_base64)?;

    if policy == HostKeyPolicy::Insecure {
        return Ok(HostKeyInfo {
            host: host.to_owned(),
            port,
            algorithm: algorithm.to_owned(),
            fingerprint_sha256,
            public_key_base64: key_base64.to_owned(),
            status: HostKeyStatus::Unverified,
        });
    }

    let resolved_path = known_hosts_path
        .map(Path::to_path_buf)
        .or_else(default_known_hosts_path)
        .ok_or_else(|| SshError::HostKeyRejected {
            host: host.to_owned(),
            port,
            fingerprint_sha256: fingerprint_sha256.clone(),
            reason: "no known_hosts path specified and HOME is unset".to_owned(),
        })?;

    // Serialize read-check-append under AcceptNew across both threads and processes so concurrent
    // connections to the same new host cannot both observe Unknown and write conflicting keys.
    let (_write_guard, _file_lock) = if policy == HostKeyPolicy::AcceptNew {
        let mem_guard = KNOWN_HOSTS_WRITE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(parent) = resolved_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                SshError::Io(format!("create known_hosts directory '{}': {err}", parent.display()))
            })?;
        }
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&resolved_path)
            .map_err(|err| {
                SshError::Io(format!("open known_hosts '{}' for locking: {err}", resolved_path.display()))
            })?;
        lock_file
            .lock()
            .map_err(|err| SshError::Io(format!("lock known_hosts '{}': {err}", resolved_path.display())))?;
        (Some(mem_guard), Some(lock_file))
    } else {
        (None, None)
    };

    let store = KnownHostsStore::load(&resolved_path)?;
    let status = store.check(host, port, algorithm, key_base64);

    match status {
        HostKeyStatus::Matched => Ok(HostKeyInfo {
            host: host.to_owned(),
            port,
            algorithm: algorithm.to_owned(),
            fingerprint_sha256,
            public_key_base64: key_base64.to_owned(),
            status: HostKeyStatus::Matched,
        }),
        HostKeyStatus::Revoked => Err(SshError::HostKeyRejected {
            host: host.to_owned(),
            port,
            fingerprint_sha256,
            reason: "server host key is marked @revoked in known_hosts".to_owned(),
        }),
        HostKeyStatus::Mismatch => Err(SshError::HostKeyRejected {
            host: host.to_owned(),
            port,
            fingerprint_sha256,
            reason: "REMOTE HOST IDENTIFICATION HAS CHANGED (key mismatch in known_hosts)".to_owned(),
        }),
        HostKeyStatus::Unknown => match policy {
            HostKeyPolicy::Strict => Err(SshError::HostKeyRejected {
                host: host.to_owned(),
                port,
                fingerprint_sha256,
                reason: format!(
                    "host not found in known_hosts ('{}') under strict policy",
                    resolved_path.display()
                ),
            }),
            HostKeyPolicy::AcceptNew => {
                append_known_host(&resolved_path, host, port, algorithm, key_base64, None)?;
                Ok(HostKeyInfo {
                    host: host.to_owned(),
                    port,
                    algorithm: algorithm.to_owned(),
                    fingerprint_sha256,
                    public_key_base64: key_base64.to_owned(),
                    status: HostKeyStatus::Added,
                })
            },
            HostKeyPolicy::Insecure => unreachable!(),
        },
        HostKeyStatus::Added | HostKeyStatus::Unverified => unreachable!(),
    }
}

fn parse_known_hosts_line(line_number: u32, line: &str) -> Option<KnownHostEntry> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let (marker, hosts_token) = if first.starts_with('@') {
        (Some(first.to_owned()), parts.next()?)
    } else {
        (None, first)
    };
    let key_type = parts.next()?.to_owned();
    let key_base64 = parts.next()?.to_owned();
    let fingerprint_sha256 = fingerprint_sha256_from_base64(&key_base64).ok()?;
    let rest: Vec<&str> = parts.collect();
    let comment = if rest.is_empty() {
        None
    } else {
        Some(rest.join(" "))
    };
    let patterns = hosts_token
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if patterns.is_empty() {
        return None;
    }
    Some(KnownHostEntry {
        line_number,
        marker,
        patterns,
        key_type,
        key_base64,
        fingerprint_sha256,
        comment,
    })
}

fn patterns_match_host(patterns: &[String], host: &str, port: u16) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if let Some(negated) = pattern.strip_prefix('!') {
            if single_pattern_matches(negated, host, port) {
                return false;
            }
        } else if single_pattern_matches(pattern, host, port) {
            matched = true;
        }
    }
    matched
}

fn single_pattern_matches(pattern: &str, host: &str, port: u16) -> bool {
    let clean_host = host.trim().trim_matches(['[', ']']);

    if let Some(hashed) = pattern.strip_prefix("|1|") {
        let lower_host = clean_host.to_ascii_lowercase();
        let lower_bracketed = format!("[{lower_host}]:{port}");
        if verify_hashed_host(hashed, &lower_bracketed) {
            return true;
        }
        if port == 22 && verify_hashed_host(hashed, &lower_host) {
            return true;
        }
        if lower_host != clean_host {
            let literal_bracketed = format!("[{clean_host}]:{port}");
            if verify_hashed_host(hashed, &literal_bracketed) {
                return true;
            }
            if port == 22 && verify_hashed_host(hashed, clean_host) {
                return true;
            }
        }
        return false;
    }

    if let Some(rest) = pattern.strip_prefix('[')
        && let Some((pat_host, pat_port_str)) = rest.rsplit_once("]:")
    {
        if let Ok(pat_port) = pat_port_str.parse::<u16>() {
            return pat_port == port && wildcard_match_ci(pat_host, clean_host);
        }
        return false;
    }

    if port == 22 {
        wildcard_match_ci(pattern, clean_host)
    } else {
        let bracketed = format!("[{clean_host}]:{port}");
        wildcard_match_ci(pattern, &bracketed)
    }
}

fn verify_hashed_host(rest: &str, candidate: &str) -> bool {
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    let Ok(salt) = STANDARD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = STANDARD.decode(hash_b64) else {
        return false;
    };
    let Ok(mut mac) = HmacSha1::new_from_slice(&salt) else {
        return false;
    };
    mac.update(candidate.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

/// Case-insensitive glob matcher supporting `*` and `?` (used for both `known_hosts` and `ssh_config`).
pub(crate) fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let txt: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}
