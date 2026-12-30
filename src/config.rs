//! Pure-Rust OpenSSH client configuration (`~/.ssh/config`) parser and host resolver.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Result, SshError};
use crate::known_hosts::{home_dir, wildcard_match_ci};
use crate::types::{ProxyJumpHop, ResolvedHostConfig};

/// Returns the default OpenSSH user configuration path (`~/.ssh/config`), if a home directory is set.
pub fn default_ssh_config_path() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh").join("config"))
}

#[derive(Debug, Clone)]
struct HostBlock {
    patterns: Vec<String>,
    directives: Vec<(String, String)>,
}

/// Parsed OpenSSH client configuration file.
#[derive(Debug, Clone, Default)]
pub struct SshConfig {
    blocks: Vec<HostBlock>,
}

impl SshConfig {
    /// Parses an OpenSSH `config` string into an [`SshConfig`].
    pub fn parse(content: &str) -> Self {
        let mut blocks = Vec::new();
        let mut current = HostBlock {
            patterns: vec!["*".to_owned()],
            directives: Vec::new(),
        };

        for raw_line in content.lines() {
            let trimmed = strip_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_key, raw_val)) = split_directive(trimmed) else {
                continue;
            };
            let key = raw_key.to_ascii_lowercase();
            let val = unquote(raw_val.trim());

            if key == "host" {
                if !current.directives.is_empty() {
                    blocks.push(current);
                }
                let patterns = split_whitespace_respecting_quotes(raw_val);
                current = HostBlock {
                    patterns,
                    directives: Vec::new(),
                };
            } else if key == "match" {
                if !current.directives.is_empty() {
                    blocks.push(current);
                }
                let patterns = if val.eq_ignore_ascii_case("all") {
                    vec!["*".to_owned()]
                } else {
                    Vec::new()
                };
                current = HostBlock {
                    patterns,
                    directives: Vec::new(),
                };
            } else {
                current.directives.push((key, val));
            }
        }

        if !current.directives.is_empty() {
            blocks.push(current);
        }

        Self { blocks }
    }

    /// Loads and parses an OpenSSH config file from disk. Missing files yield an empty config.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(SshError::Io(format!("read ssh config '{}': {err}", path.display()))),
        }
    }

    /// Resolves effective SSH connection settings for `alias` using OpenSSH first-match-wins rules.
    pub fn resolve(&self, alias: &str) -> ResolvedHostConfig {
        let mut host_name: Option<String> = None;
        let mut user: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut identity_files: Vec<String> = Vec::new();
        let mut proxy_jump: Option<String> = None;
        let mut forward_agent: Option<bool> = None;
        let mut server_alive_interval: Option<u32> = None;
        let mut connect_timeout: Option<u32> = None;

        for block in &self.blocks {
            if !host_block_matches(&block.patterns, alias) {
                continue;
            }
            for (key, value) in &block.directives {
                match key.as_str() {
                    "hostname" if host_name.is_none() => {
                        host_name = Some(value.clone());
                    },
                    "user" if user.is_none() => {
                        user = Some(value.clone());
                    },
                    "port" if port.is_none() => {
                        if let Ok(parsed) = value.parse::<u16>()
                            && parsed > 0
                        {
                            port = Some(parsed);
                        }
                    },
                    "identityfile" => {
                        let expanded = expand_tilde(value);
                        if !identity_files.contains(&expanded) {
                            identity_files.push(expanded);
                        }
                    },
                    "proxyjump" if proxy_jump.is_none() => {
                        if !value.eq_ignore_ascii_case("none") {
                            proxy_jump = Some(value.clone());
                        } else {
                            proxy_jump = Some(String::new());
                        }
                    },
                    "forwardagent" if forward_agent.is_none() => {
                        forward_agent = parse_ssh_bool(value);
                    },
                    "serveraliveinterval" if server_alive_interval.is_none() => {
                        if let Ok(secs) = value.parse::<u32>() {
                            server_alive_interval = Some(secs);
                        }
                    },
                    "connecttimeout" if connect_timeout.is_none() => {
                        if let Ok(secs) = value.parse::<u32>() {
                            connect_timeout = Some(secs);
                        }
                    },
                    _ => {},
                }
            }
        }

        let effective_port = port.unwrap_or(22);
        let effective_host = match host_name {
            Some(raw_host) => expand_tokens(&raw_host, alias, effective_port, user.as_deref()),
            None => alias.to_owned(),
        };
        let effective_proxy_jump = proxy_jump.filter(|s| !s.is_empty());

        ResolvedHostConfig {
            alias: alias.to_owned(),
            host_name: effective_host,
            user,
            port: effective_port,
            identity_files,
            proxy_jump: effective_proxy_jump,
            forward_agent: forward_agent.unwrap_or(false),
            server_alive_interval,
            connect_timeout,
        }
    }
}

/// Convenience helper parsing an OpenSSH config string and resolving `alias`.
pub fn resolve_host_config_from_str(config_text: &str, alias: &str) -> ResolvedHostConfig {
    SshConfig::parse(config_text).resolve(alias)
}

/// Convenience helper loading an OpenSSH config file (or `~/.ssh/config`) and resolving `alias`.
pub fn resolve_host_config(alias: &str, config_path: Option<&Path>) -> Result<ResolvedHostConfig> {
    let resolved_path = config_path
        .map(Path::to_path_buf)
        .or_else(default_ssh_config_path);
    match resolved_path {
        Some(path) => Ok(SshConfig::load(&path)?.resolve(alias)),
        None => Ok(SshConfig::default().resolve(alias)),
    }
}

/// Parses an OpenSSH `ProxyJump` comma-separated specification (e.g. `jump@bastion:2222,hop2`).
pub fn parse_proxy_jump_spec(spec: &str) -> Result<Vec<ProxyJumpHop>> {
    let mut hops = Vec::new();
    for raw_hop in spec.split(',') {
        let token = raw_hop.trim();
        if token.is_empty() || token.eq_ignore_ascii_case("none") {
            continue;
        }
        let (user, host_port) = match token.split_once('@') {
            Some((u, rest)) if !u.is_empty() => (Some(u.to_owned()), rest),
            Some(_) => {
                return Err(SshError::InvalidArgument(format!("empty user in ProxyJump hop '{token}'")));
            },
            None => (None, token),
        };
        let (host, port) = parse_host_port(host_port)?;
        hops.push(ProxyJumpHop { user, host, port });
    }
    Ok(hops)
}

fn parse_host_port(input: &str) -> Result<(String, u16)> {
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((host, port_str)) = rest.rsplit_once("]:") {
            if host.is_empty() {
                return Err(SshError::InvalidArgument(format!("empty ProxyJump host in '{input}'")));
            }
            let port =
                port_str.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
                    SshError::InvalidArgument(format!("invalid ProxyJump port in '{input}'"))
                })?;
            return Ok((host.to_owned(), port));
        }
        if let Some(host) = rest.strip_suffix(']') {
            if host.is_empty() {
                return Err(SshError::InvalidArgument(format!("empty ProxyJump host in '{input}'")));
            }
            return Ok((host.to_owned(), 22));
        }
        return Err(SshError::InvalidArgument(format!(
            "unclosed bracket in ProxyJump host '{input}'"
        )));
    }

    if let Some((host, port_str)) = input.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return Err(SshError::InvalidArgument(format!("empty ProxyJump host in '{input}'")));
        }
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| SshError::InvalidArgument(format!("invalid ProxyJump port in '{input}'")))?;
        return Ok((host.to_owned(), port));
    }

    if input.is_empty() {
        return Err(SshError::InvalidArgument("empty ProxyJump host".to_owned()));
    }
    Ok((input.to_owned(), 22))
}

fn host_block_matches(patterns: &[String], alias: &str) -> bool {
    let mut matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if wildcard_match_ci(neg, alias) {
                return false;
            }
        } else if wildcard_match_ci(pat, alias) {
            matched = true;
        }
    }
    matched
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {},
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'=' {
        idx += 1;
    }
    if idx == 0 || idx >= bytes.len() {
        return None;
    }
    let key = &line[..idx];
    let mut rest = line[idx..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

fn split_whitespace_respecting_quotes(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            },
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_ssh_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return home.join(rest).to_string_lossy().into_owned();
    }
    if path == "~"
        && let Some(home) = home_dir()
    {
        return home.to_string_lossy().into_owned();
    }
    path.to_owned()
}

fn expand_tokens(template: &str, alias: &str, port: u16, user: Option<&str>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%'
            && let Some(&next) = chars.peek()
        {
            match next {
                '%' => {
                    chars.next();
                    out.push('%');
                },
                'h' => {
                    chars.next();
                    out.push_str(alias);
                },
                'p' => {
                    chars.next();
                    out.push_str(&port.to_string());
                },
                'r' => {
                    chars.next();
                    if let Some(u) = user {
                        out.push_str(u);
                    }
                },
                _ => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}
