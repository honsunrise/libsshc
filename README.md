# libsshc

Pure-Rust SSHv2 client, SFTP resumable file transfer, interactive PTY shell, and port-forwarding engine (`libsshc`) with a capability-enforced Native Shell (`nshm`) module wrapper (`nsh-ssh`).

Zero OpenSSL and zero external `ssh` binary dependencies.

## Workspace Crates

| Crate | Path | Description |
| --- | --- | --- |
| `libsshc` | `.` | Pure-Rust SSHv2/SFTP/PTY/port-forwarding library (`default = []`, zero `nsh-core` dependency by default; optional `nsh` feature for `JsObject`/`PropEnum` derives) |
| `nsh-ssh` | `crates/nsh-ssh` | Native Shell (`nshm`) module exporting `Ssh`, `SshSession`, `SshShell`, and `PortForwardHandle` under `"nsh-ssh"` |

## Capabilities

- **SSHv2 Transport & Auth**: Ed25519, ECDSA, and RSA private keys (PEM/OpenSSH string or file path with optional passphrase), password auth, and keyboard-interactive auth (with automatic fallback).
- **Host Key Verification**: Pure-Rust `known_hosts` parser, matcher (wildcards, `!negations`, `[host]:port`, OpenSSH `|1|...` HMAC-SHA1 hashes, `@revoked`), SHA-256 fingerprint reporting, and writer (`strict`, `acceptNew`, `insecure`).
- **SSH Config Resolution**: Pure-Rust `~/.ssh/config` parser supporting `Host` wildcards and negations, `HostName` (`%h`, `%p`, `%r`, `%%`), `User`, `Port`, `IdentityFile`, `ProxyJump`, `ForwardAgent`, `ServerAliveInterval`, and `ConnectTimeout`.
- **Command Execution & Interactive PTY**: `exec(command, options?)` returning stdout, stderr, exit code, signal, and timeout status; `openShell(options?)` with PTY resize, write, read/event polling, and clean close.
- **SFTP & Resumable Transfers**: `sftpStat`, `sftpListDir`, `sftpMkdir`, `sftpRemove`, `sftpRename`, `sftpReadFile`, `sftpWriteFile`, plus chunked streaming `uploadFile` and `downloadFile` with `resume: true` byte-offset detection and progress reporting.
- **Port Forwarding & Multi-Hop**: Local (`-L`), remote (`-R`), dynamic RFC 1928 SOCKS5 proxy (`-D`), and multi-hop `ProxyJump` chaining over `direct-tcpip` channels.

## Native Shell Capability Enforcement

`nsh-ssh` enforces Native Shell's `Access` sandbox on every privileged call:

- `capabilities.network.sockets`: Required for target SSH hosts, `ProxyJump` bastions, and port-forwarding endpoints.
- `capabilities.fs.read`: Required for local private key files, `known_hosts` (`strict`), `resolveHostConfig`, `readKnownHosts`, and `uploadFile` sources (with symlink canonicalization).
- `capabilities.fs.write`: Required for `known_hosts` under `acceptNew` and `downloadFile` destinations (with symlink canonicalization).

## Usage (Rust)

```rust
use libsshc::{ExecOptions, HostKeyPolicy, SshAuthConfig, SshConnectOptions, SshSession};

async fn run() -> libsshc::Result<()> {
    let session = SshSession::connect(SshConnectOptions {
        host: "10.0.0.10".to_owned(),
        port: Some(22),
        username: "deploy".to_owned(),
        auth: SshAuthConfig::private_key_file("/home/deploy/.ssh/id_ed25519", None),
        host_key_policy: Some(HostKeyPolicy::Strict),
        known_hosts_path: None,
        connect_timeout_ms: Some(10_000),
        keepalive_interval_secs: Some(30),
        keepalive_max: Some(3),
        jump_hosts: None,
    })
    .await?;

    let result = session.exec("uname -a", ExecOptions::default()).await?;
    println!("exit={:?} stdout={}", result.exit_code, result.stdout);
    session.disconnect().await?;
    Ok(())
}
```

## Usage (Native Shell TSX)

```tsx
import { Ssh } from "nsh-ssh";

const cfg = Ssh.parseHostConfig("Host web\n  HostName 10.0.0.10\n  User deploy\n", "web");
const session = await Ssh.connect({
  host: cfg.hostName,
  port: cfg.port,
  username: cfg.user ?? "deploy",
  auth: { method: "password", password: "..." },
  hostKeyPolicy: "strict",
});
const res = await session.exec("uname -a");
await session.disconnect();
```

See [crates/nsh-ssh/examples/ssh-console/](crates/nsh-ssh/examples/ssh-console/) for a complete standalone interactive TSX example.

## Development & Verification

```bash
devenv shell -- bash -c '
  taplo format --check
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo clippy -p libsshc --no-default-features --all-targets -- -D warnings
  cargo clippy -p nsh-ssh --no-default-features --all-targets -- -D warnings
  cargo test --workspace
  cargo test -p libsshc --no-default-features
  cargo test -p nsh-ssh --no-default-features
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  cargo publish --workspace --dry-run --allow-dirty
'
```

## License

Licensed under the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)).
