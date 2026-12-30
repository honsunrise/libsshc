import { computed, mount, platform, Scroll, signal, Text, View, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Window } from "nsh/desktop";
import {
  Ssh,
  type HostKeyPolicy,
  type KnownHostEntry,
  type PortForwardHandle,
  type ProxyJumpHop,
  type ResolvedHostConfig,
  type SftpDirEntry,
  type SshSession,
} from "nsh-ssh";
import {
  Badge,
  type BadgeTone,
  EmptyState,
  KeyValueRow,
  KpiCard,
  MeterBar,
  NavItem,
  PillButton,
  SectionCard,
} from "./components";

type ActiveTab = "config" | "knownHosts" | "session" | "sftp" | "forwards";
type ForwardMode = "local" | "remote" | "socks5";

const SAMPLE_SSH_CONFIG = `Host prod-web
  HostName 10.42.0.10
  User deploy
  Port 2222
  IdentityFile ~/.ssh/id_ed25519_prod
  ProxyJump ops@bastion.example.com:2200,relay.internal
  ForwardAgent yes
  ServerAliveInterval 30
  ConnectTimeout 10

Host *.staging.internal !db.staging.internal
  HostName %h.corp.example
  User sre
  Port 2202
  IdentityFile ~/.ssh/id_staging

Host bastion.example.com
  HostName 203.0.113.10
  User ops
  Port 2200
  IdentityFile ~/.ssh/id_bastion

Host *
  User admin
  Port 22
  IdentityFile ~/.ssh/id_ed25519
`;

const SAMPLE_KNOWN_HOSTS = `[10.42.0.10]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl prod-web
bastion.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1 bastion
|1|F1E1lu/91122334455667788990=|aBcDeFgHiJkLmNoPqRsTuVwXyZ0= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl hashed-node
@revoked old.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g revoked
`;

const SAMPLE_KEY_BASE64 =
  "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

function policyTone(policy: HostKeyPolicy): BadgeTone {
  switch (policy) {
    case "strict":
      return "good";
    case "acceptNew":
      return "warn";
    case "insecure":
      return "danger";
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

function App() {
  const info = Ssh.engineInfo();
  const activeTab = signal<ActiveTab>("config");
  const aliasInput = signal<string>("prod-web");
  const hostPolicy = signal<HostKeyPolicy>("strict");
  const knownHostFilter = signal<string>("");
  const keyBase64Input = signal<string>(SAMPLE_KEY_BASE64);

  // Session & PTY state
  const remoteCmd = signal<string>("uname -a");
  const ptyCols = signal<number>(120);
  const ptyRows = signal<number>(36);
  const connectStatus = signal<string>("Disconnected (configure host and press Connect)");
  const sessionHandle = signal<SshSession | null>(null);
  const execOutput = signal<string>("");

  // SFTP & resumable transfer state
  const sftpRemoteDir = signal<string>("/var/releases");
  const sftpLocalPath = signal<string>("/tmp/release-bundle.tar.zst");
  const sftpRemotePath = signal<string>("/var/releases/release-bundle.tar.zst");
  const sftpResume = signal<boolean>(true);
  const sftpChunkKiB = signal<number>(256);
  const sftpEntries = signal<SftpDirEntry[]>([]);
  const sftpStatus = signal<string>("Ready · connect a session to browse or resume transfers");
  const transferDoneBytes = signal<number>(3_145_728);
  const transferTotalBytes = signal<number>(8_388_608);
  const transferResumedFrom = signal<number>(2_097_152);

  // Port forwards & ProxyJump state
  const forwardMode = signal<ForwardMode>("local");
  const bindHost = signal<string>("127.0.0.1");
  const bindPort = signal<string>("15432");
  const targetHost = signal<string>("10.42.0.25");
  const targetPort = signal<string>("5432");
  const proxyJumpInput = signal<string>("ops@bastion.example.com:2200,relay.internal");
  const forwardStatus = signal<string>("Idle · select -L, -R, or -D tunnel mode");
  const activeForward = signal<PortForwardHandle | null>(null);

  const isCompact = computed(() => windowSize().width < (platform.desktop ? 760 : 900));

  const resolvedConfig = computed<ResolvedHostConfig>(() =>
    Ssh.parseHostConfig(SAMPLE_SSH_CONFIG, aliasInput().trim() || "prod-web"),
  );

  const jumpHops = computed<ProxyJumpHop[]>(() => {
    const spec = resolvedConfig().proxyJump;
    if (!spec) {
      return [];
    }
    try {
      return Ssh.parseProxyJump(spec);
    } catch {
      return [];
    }
  });

  const customJumpParse = computed<{ hops: ProxyJumpHop[]; error: string | null }>(() => {
    const raw = proxyJumpInput().trim();
    if (!raw) {
      return { hops: [], error: null };
    }
    try {
      return { hops: Ssh.parseProxyJump(raw), error: null };
    } catch (err) {
      return { hops: [], error: err instanceof Error ? err.message : String(err) };
    }
  });

  const knownHosts = computed<KnownHostEntry[]>(() => Ssh.parseKnownHosts(SAMPLE_KNOWN_HOSTS));

  const filteredKnownHosts = computed<KnownHostEntry[]>(() => {
    const q = knownHostFilter().trim().toLowerCase();
    if (!q) return knownHosts();
    return knownHosts().filter((entry) =>
      [entry.patterns.join(" "), entry.keyType, entry.fingerprintSha256, entry.marker ?? "", entry.comment ?? ""]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
  });

  const computedFingerprint = computed<string>(() => {
    const raw = keyBase64Input().trim();
    if (!raw) return "Enter a base64 OpenSSH public key blob";
    try {
      return Ssh.fingerprintSha256(raw);
    } catch (err) {
      return `Invalid key blob: ${err instanceof Error ? err.message : String(err)}`;
    }
  });

  const cyclePolicy = () => {
    const cur = hostPolicy();
    if (cur === "strict") {
      hostPolicy.set("acceptNew");
    } else if (cur === "acceptNew") {
      hostPolicy.set("insecure");
    } else {
      hostPolicy.set("strict");
    }
  };

  const tryConnect = async () => {
    const cfg = resolvedConfig();
    connectStatus.set(`Connecting to ${cfg.hostName}:${cfg.port}...`);
    try {
      const sess = await Ssh.connect({
        host: cfg.hostName,
        port: cfg.port,
        username: cfg.user ?? "root",
        auth: {
          method: "password",
          password: "",
        },
        hostKeyPolicy: hostPolicy(),
        connectTimeoutMs: 1500,
      });
      sessionHandle.set(sess);
      connectStatus.set(`Connected: ${sess.info.username}@${sess.info.host}:${sess.info.port}`);
      execOutput.set(
        `[connected] ${sess.info.username}@${sess.info.host}:${sess.info.port}\n[host-key] ${sess.info.hostKey.keyType} ${sess.info.hostKey.fingerprintSha256}`,
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      connectStatus.set(`Blocked/Failed: ${message}`);
      execOutput.set(`$ ssh ${cfg.user ?? "root"}@${cfg.hostName} -p ${cfg.port}\nerror: ${message}`);
    }
  };

  const tryDisconnect = async () => {
    const sess = sessionHandle();
    if (!sess) return;
    try {
      await sess.disconnect();
    } finally {
      sessionHandle.set(null);
      connectStatus.set("Disconnected");
    }
  };

  const runExec = async () => {
    const sess = sessionHandle();
    if (!sess) {
      execOutput.set("No active session. Connect first to execute remote commands.");
      return;
    }
    try {
      const res = await sess.exec(remoteCmd(), { timeoutMs: 5000 });
      execOutput.set(`$ ${remoteCmd()}\n[exit=${res.exitCode ?? -1}]\n${res.stdout}${res.stderr}`);
    } catch (err) {
      execOutput.set(err instanceof Error ? err.message : String(err));
    }
  };

  const runSftpList = async () => {
    const sess = sessionHandle();
    if (!sess) {
      sftpStatus.set("No active session · connect first to list remote SFTP directory");
      return;
    }
    try {
      const entries = await sess.sftpListDir(sftpRemoteDir());
      sftpEntries.set(entries);
      sftpStatus.set(`Listed ${entries.length} entries in ${sftpRemoteDir()}`);
    } catch (err) {
      sftpStatus.set(`SFTP error: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const runSftpUpload = async () => {
    const sess = sessionHandle();
    if (!sess) {
      sftpStatus.set("No active session · connect first to run resumable upload");
      return;
    }
    try {
      const res = await sess.uploadFile(sftpLocalPath(), sftpRemotePath(), {
        resume: sftpResume(),
        chunkSize: sftpChunkKiB() * 1024,
      });
      transferDoneBytes.set(res.bytesTransferred);
      transferTotalBytes.set(res.totalBytes);
      transferResumedFrom.set(res.resumedFrom);
      sftpStatus.set(
        `Uploaded ${formatBytes(res.bytesTransferred)} / ${formatBytes(res.totalBytes)} (resumed from ${formatBytes(res.resumedFrom)})`,
      );
    } catch (err) {
      sftpStatus.set(`Upload blocked/failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const startForward = async () => {
    const sess = sessionHandle();
    if (!sess) {
      forwardStatus.set("No active session · connect first to open port forward");
      return;
    }
    const bPort = Number.parseInt(bindPort(), 10) || 0;
    const tPort = Number.parseInt(targetPort(), 10) || 0;
    try {
      let handle: PortForwardHandle;
      if (forwardMode() === "local") {
        handle = await sess.forwardLocal(bindHost(), bPort, targetHost(), tPort);
      } else if (forwardMode() === "remote") {
        handle = await sess.forwardRemote(bindHost(), bPort, targetHost(), tPort);
      } else {
        handle = await sess.forwardSocks5(bindHost(), bPort);
      }
      activeForward.set(handle);
      forwardStatus.set(`Active ${handle.info.kind} tunnel on ${handle.info.bindHost}:${handle.bindPort}`);
    } catch (err) {
      forwardStatus.set(`Forward blocked/failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const stopForward = async () => {
    const fwd = activeForward();
    if (!fwd) return;
    try {
      await fwd.stop();
    } finally {
      activeForward.set(null);
      forwardStatus.set("Tunnel stopped");
    }
  };

  const tabs = (): Array<{ id: ActiveTab; label: string; count?: string }> => [
    { id: "config", label: "SSH Config", count: `${jumpHops().length} hop` },
    { id: "knownHosts", label: "Known Hosts", count: `${knownHosts().length}` },
    { id: "session", label: "Session", count: sessionHandle() ? "ON" : "IDLE" },
    { id: "sftp", label: "SFTP Transfer", count: sftpResume() ? "RESUME" : "FULL" },
    { id: "forwards", label: "Port Forwards", count: forwardMode().toUpperCase() },
  ];

  const renderConfigTab = () => {
    const cfg = resolvedConfig();
    const hops = jumpHops();
    return (
      <View class="gap-4">
        <View class="flex-row flex-wrap gap-3">
          <KpiCard
            title="Resolved Target"
            value={`${cfg.hostName}:${cfg.port}`}
            subtitle={`User: ${cfg.user ?? "(default)"} · Alias: ${cfg.alias}`}
            badge={cfg.port === 22 ? "DEFAULT" : `:${cfg.port}`}
            badgeTone="accent"
          />
          <KpiCard
            title="ProxyJump Chain"
            value={hops.length > 0 ? `${hops.length} Bastion(s)` : "Direct"}
            subtitle={
              hops.length > 0
                ? hops.map((h) => `${h.user ? `${h.user}@` : ""}${h.host}:${h.port}`).join(" -> ")
                : "No intermediate jump hops"
            }
            badge={hops.length > 0 ? "MULTI-HOP" : "DIRECT"}
            badgeTone={hops.length > 0 ? "accent" : "good"}
          />
          <KpiCard
            title="Transport Policy"
            value={hostPolicy().toUpperCase()}
            subtitle={`Keepalive ${cfg.serverAliveInterval ?? 0}s · Timeout ${cfg.connectTimeout ?? 0}s`}
            badge={cfg.forwardAgent ? "AGENT FWD" : "ISOLATED"}
            badgeTone={policyTone(hostPolicy())}
          />
        </View>

        <SectionCard
          title="Host Alias Resolver"
          subtitle="OpenSSH ~/.ssh/config wildcard, negation (!host), and %h/%p/%r token expansion"
          badge="Pure Rust"
          badgeTone="accent"
        >
          <View class="flex-row flex-wrap items-center gap-2">
            <View class="min-w-[220px] flex-1">
              <Input
                testID="alias-input"
                value={aliasInput()}
                placeholder="Enter SSH host alias (e.g. prod-web, api.staging.internal)"
                onChange={({ value }) => aliasInput.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
              />
            </View>
            <PillButton
              label="Prod Alias"
              active={aliasInput() === "prod-web"}
              onPress={() => aliasInput.set("prod-web")}
            />
            <PillButton
              label="Staging Wildcard"
              active={aliasInput() === "api.staging.internal"}
              onPress={() => aliasInput.set("api.staging.internal")}
            />
            <PillButton
              label="Negated DB"
              active={aliasInput() === "db.staging.internal"}
              onPress={() => aliasInput.set("db.staging.internal")}
            />
          </View>
        </SectionCard>

        <SectionCard
          title="Resolved Host Target"
          subtitle="Effective directives computed with OpenSSH first-match-wins semantics"
          badge={`Port ${cfg.port}`}
          badgeTone="good"
        >
          <Text class="text-xs font-semibold text-foreground">
            {`Target: ${cfg.user ?? "(default)"}@${cfg.hostName}:${cfg.port}`}
          </Text>
          <KeyValueRow label="Effective HostName" value={cfg.hostName} mono />
          <KeyValueRow label="Effective User" value={cfg.user ?? "(default)"} mono />
          <KeyValueRow label="ForwardAgent" value={cfg.forwardAgent ? "yes" : "no"} />
          <KeyValueRow
            label="Keepalive / Timeout"
            value={`${cfg.serverAliveInterval ?? 0}s / ${cfg.connectTimeout ?? 0}s`}
          />
          <KeyValueRow
            label={`IdentityFiles (${cfg.identityFiles.length})`}
            value={cfg.identityFiles.join(", ") || "none"}
            mono
          />
          <Text class="text-xs font-medium text-primary pt-1">
            {hops.length > 0
              ? `ProxyJump Hops (${hops.length}): ${hops
                  .map((h) => `${h.user ? `${h.user}@` : ""}${h.host}:${h.port}`)
                  .join(" -> ")}`
              : "ProxyJump Hops (0): Direct connection"}
          </Text>
        </SectionCard>

        <SectionCard title="Source ssh_config Buffer" subtitle="Parsed in memory via Ssh.parseHostConfig">
          <View class="rounded-lg border border-border p-3" style={{ backgroundColor: "#0f172a" }}>
            <Text class="text-[11px] font-mono" style={{ color: "#cbd5e1" }}>
              {SAMPLE_SSH_CONFIG.trim()}
            </Text>
          </View>
        </SectionCard>
      </View>
    );
  };

  const renderKnownHostsTab = () => {
    const all = knownHosts();
    const visible = filteredKnownHosts();
    const revokedCount = all.filter((e) => e.marker === "@revoked").length;
    const hashedCount = all.filter((e) => e.patterns.some((p) => p.startsWith("|1|"))).length;

    return (
      <View class="gap-4">
        <View class="flex-row flex-wrap gap-3">
          <KpiCard
            title="Parsed Known Hosts"
            value={`${all.length} Entries`}
            subtitle="OpenSSH plain, [host]:port, hashed |1|, and markers"
            badge="VERIFIED"
            badgeTone="good"
          />
          <KpiCard
            title="Hashed Patterns"
            value={`${hashedCount} HMAC-SHA1`}
            subtitle="OpenSSH |1|salt|hash constant-time matching"
            badge="HASHED"
            badgeTone="accent"
          />
          <KpiCard
            title="Revoked Keys"
            value={`${revokedCount} Revoked`}
            subtitle="Automatically rejected before host trust acceptance"
            badge={revokedCount > 0 ? "@revoked" : "CLEAN"}
            badgeTone={revokedCount > 0 ? "danger" : "good"}
          />
        </View>

        <SectionCard
          title={`Parsed Known Hosts (${all.length})`}
          subtitle="Filter by hostname pattern, key algorithm, or SHA-256 fingerprint"
          badge={`${visible.length} shown`}
          badgeTone="accent"
        >
          <Input
            testID="known-hosts-filter"
            value={knownHostFilter()}
            placeholder="Filter host patterns, ssh-ed25519, @revoked, SHA256..."
            onChange={({ value }) => knownHostFilter.set(value)}
            class="h-8 rounded-lg border border-border bg-background px-3 text-xs text-foreground"
          />
          {visible.length === 0 ? (
            <EmptyState message="No known_hosts entries match the current filter." />
          ) : (
            visible.map((entry) => {
              const isRevoked = entry.marker === "@revoked";
              const isHashed = entry.patterns.some((p) => p.startsWith("|1|"));
              return (
                <View class="rounded-lg border border-border/70 bg-secondary/25 p-3 gap-2">
                  <View class="flex-row flex-wrap items-center justify-between gap-2">
                    <Text class="text-xs font-semibold text-foreground">
                      {`${entry.marker ? `${entry.marker} ` : ""}${entry.patterns.join(", ")} (${entry.keyType})`}
                    </Text>
                    <View class="flex-row gap-1.5">
                      <Badge label={entry.keyType} tone="accent" />
                      {isHashed ? <Badge label="HMAC-SHA1" tone="warn" /> : null}
                      <Badge label={isRevoked ? "REVOKED" : "TRUSTED"} tone={isRevoked ? "danger" : "good"} />
                    </View>
                  </View>
                  <View class="rounded-md px-3 py-2" style={{ backgroundColor: "#0f172a" }}>
                    <Text class="text-[11px] font-mono" style={{ color: isRevoked ? "#fda4af" : "#38bdf8" }}>
                      {entry.fingerprintSha256}
                    </Text>
                  </View>
                  <Text class="text-[11px] text-muted-foreground">
                    {`Line ${entry.lineNumber}${entry.comment ? ` · ${entry.comment}` : ""}`}
                  </Text>
                </View>
              );
            })
          )}
        </SectionCard>

        <SectionCard
          title="SHA-256 Key Fingerprint Inspector"
          subtitle="Compute OpenSSH SHA256:... fingerprints directly from wire-format base64 public keys"
          badge="SHA-256"
          badgeTone="accent"
        >
          <Input
            testID="fingerprint-input"
            value={keyBase64Input()}
            placeholder="Paste base64 wire-format SSH public key blob"
            onChange={({ value }) => keyBase64Input.set(value)}
            class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
          />
          <View class="rounded-lg p-3" style={{ backgroundColor: "#0f172a" }}>
            <Text class="text-xs font-mono" style={{ color: "#34d399" }}>
              {computedFingerprint()}
            </Text>
          </View>
        </SectionCard>
      </View>
    );
  };

  const renderSessionTab = () => {
    const sess = sessionHandle();
    const cfg = resolvedConfig();
    return (
      <View class="gap-4">
        <View class="flex-row flex-wrap gap-3">
          <KpiCard
            title="Session State"
            value={sess ? "CONNECTED" : "DISCONNECTED"}
            subtitle={sess ? `${sess.info.username}@${sess.info.host}:${sess.info.port}` : `${cfg.hostName}:${cfg.port}`}
            badge={sess ? "LIVE" : "SANDBOXED"}
            badgeTone={sess ? "good" : "neutral"}
          />
          <KpiCard
            title="PTY Geometry"
            value={`${ptyCols()} × ${ptyRows()}`}
            subtitle="xterm-256color · interactive resize supported"
            badge="PTY"
            badgeTone="accent"
          />
          <KpiCard
            title="Host Verification"
            value={hostPolicy()}
            subtitle={sess ? sess.info.hostKey.fingerprintSha256 : "Checked before auth completes"}
            badgeTone={policyTone(hostPolicy())}
          />
        </View>

        <SectionCard
          title="Live Session Control"
          subtitle="Enforces capabilities.network.sockets, capabilities.fs.read, and host key policy"
          badge={sess ? "ACTIVE" : "READY"}
          badgeTone={sess ? "good" : "accent"}
        >
          <Text class="text-xs text-muted-foreground">{connectStatus()}</Text>
          <View class="flex-row flex-wrap items-center gap-2">
            <PillButton label="Connect" tone="primary" onPress={tryConnect} />
            {sess ? <PillButton label="Disconnect" tone="danger" onPress={tryDisconnect} /> : null}
            <PillButton
              label="80×24"
              active={ptyCols() === 80 && ptyRows() === 24}
              onPress={() => {
                ptyCols.set(80);
                ptyRows.set(24);
              }}
            />
            <PillButton
              label="120×36"
              active={ptyCols() === 120 && ptyRows() === 36}
              onPress={() => {
                ptyCols.set(120);
                ptyRows.set(36);
              }}
            />
            <PillButton
              label="160×48"
              active={ptyCols() === 160 && ptyRows() === 48}
              onPress={() => {
                ptyCols.set(160);
                ptyRows.set(48);
              }}
            />
          </View>

          <View class="flex-row items-center gap-2 pt-1">
            <View class="flex-1">
              <Input
                testID="cmd-input"
                value={remoteCmd()}
                onChange={({ value }) => remoteCmd.set(value)}
                class="h-9 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
              />
            </View>
            <PillButton label="Run Exec" tone="accent" onPress={runExec} />
          </View>
        </SectionCard>

        <SectionCard
          title="Terminal & Diagnostic Output"
          subtitle={`PTY ${ptyCols()}×${ptyRows()} · stdout / stderr / sandbox audit`}
          badge="MONOSPACE"
        >
          <View class="rounded-lg border border-border p-3.5 gap-1" style={{ backgroundColor: "#0b1120" }}>
            <Text class="text-[11px] font-mono" style={{ color: "#94a3b8" }}>
              {`${cfg.user ?? "root"}@${cfg.hostName}:${cfg.port} [${hostPolicy()}]`}
            </Text>
            <Text class="text-xs font-mono" style={{ color: "#e2e8f0" }}>
              {execOutput() || "$ waiting for connection or exec command..."}
            </Text>
          </View>
        </SectionCard>
      </View>
    );
  };

  const renderSftpTab = () => {
    const pct =
      transferTotalBytes() > 0 ? (transferDoneBytes() / transferTotalBytes()) * 100 : 0;
    const resumedPct =
      transferTotalBytes() > 0 ? (transferResumedFrom() / transferTotalBytes()) * 100 : 0;

    return (
      <View class="gap-4">
        <View class="flex-row flex-wrap gap-3">
          <KpiCard
            title="Transfer Progress"
            value={`${pct.toFixed(0)}%`}
            subtitle={`${formatBytes(transferDoneBytes())} of ${formatBytes(transferTotalBytes())}`}
            badge={sftpResume() ? "RESUMABLE" : "OVERWRITE"}
            badgeTone={sftpResume() ? "good" : "warn"}
            meterPercent={pct}
            meterTone="accent"
          />
          <KpiCard
            title="Resumed Offset"
            value={formatBytes(transferResumedFrom())}
            subtitle={`${resumedPct.toFixed(0)}% skipped via remote stat offset detection`}
            badge="OFFSET"
            badgeTone="accent"
            meterPercent={resumedPct}
            meterTone="good"
          />
          <KpiCard
            title="Chunk Pipeline"
            value={`${sftpChunkKiB()} KiB`}
            subtitle="Streaming SFTP v3 frames with sandboxed local FS"
            badge="SFTP"
            badgeTone="neutral"
          />
        </View>

        <SectionCard
          title="SFTP Resumable Transfer Planner"
          subtitle="Chunked uploadFile / downloadFile with byte-offset resumption and fs.read / fs.write capability checks"
          badge={sftpResume() ? "resume: true" : "resume: false"}
          badgeTone={sftpResume() ? "good" : "warn"}
        >
          <Text class="text-xs text-muted-foreground">{sftpStatus()}</Text>
          <View class="gap-2">
            <Input
              testID="sftp-local-input"
              value={sftpLocalPath()}
              placeholder="Local file path"
              onChange={({ value }) => sftpLocalPath.set(value)}
              class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
            />
            <Input
              testID="sftp-remote-input"
              value={sftpRemotePath()}
              placeholder="Remote SFTP destination path"
              onChange={({ value }) => sftpRemotePath.set(value)}
              class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
            />
          </View>
          <View class="flex-row flex-wrap items-center gap-2">
            <PillButton
              label={sftpResume() ? "Resume: ON" : "Resume: OFF"}
              tone={sftpResume() ? "good" : "warn"}
              onPress={() => sftpResume.set(!sftpResume())}
            />
            <PillButton
              label="64 KiB"
              active={sftpChunkKiB() === 64}
              onPress={() => sftpChunkKiB.set(64)}
            />
            <PillButton
              label="256 KiB"
              active={sftpChunkKiB() === 256}
              onPress={() => sftpChunkKiB.set(256)}
            />
            <PillButton
              label="1 MiB"
              active={sftpChunkKiB() === 1024}
              onPress={() => sftpChunkKiB.set(1024)}
            />
            <PillButton label="Start Upload" tone="primary" onPress={runSftpUpload} />
          </View>
          <MeterBar
            percent={pct}
            tone="accent"
            label={`Active Stream · ${sftpRemotePath()}`}
            valueLabel={`${formatBytes(transferDoneBytes())} / ${formatBytes(transferTotalBytes())}`}
          />
        </SectionCard>

        <SectionCard
          title="Remote Directory Browser"
          subtitle="Inspect remote metadata via session.sftpListDir(path)"
          badge={`${sftpEntries().length} items`}
        >
          <View class="flex-row items-center gap-2">
            <View class="flex-1">
              <Input
                testID="sftp-dir-input"
                value={sftpRemoteDir()}
                onChange={({ value }) => sftpRemoteDir.set(value)}
                class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
              />
            </View>
            <PillButton label="List Dir" tone="accent" onPress={runSftpList} />
          </View>
          {sftpEntries().length === 0 ? (
            <EmptyState message="Connect a session and press List Dir to inspect remote SFTP directory entries." />
          ) : (
            sftpEntries().map((entry) => (
              <KeyValueRow
                label={`${entry.name} (${entry.kind})`}
                value={formatBytes(entry.size)}
                mono
              />
            ))
          )}
        </SectionCard>
      </View>
    );
  };

  const renderForwardsTab = () => {
    const parsed = customJumpParse();
    const fwd = activeForward();

    return (
      <View class="gap-4">
        <View class="flex-row flex-wrap gap-3">
          <KpiCard
            title="Tunnel Mode"
            value={forwardMode() === "local" ? "-L Local" : forwardMode() === "remote" ? "-R Remote" : "-D SOCKS5"}
            subtitle={
              forwardMode() === "socks5"
                ? `RFC 1928 proxy on ${bindHost()}:${bindPort()}`
                : `${bindHost()}:${bindPort()} -> ${targetHost()}:${targetPort()}`
            }
            badge={fwd ? "ACTIVE" : "READY"}
            badgeTone={fwd ? "good" : "accent"}
          />
          <KpiCard
            title="ProxyJump Hops"
            value={`${parsed.hops.length} Hop(s)`}
            subtitle={parsed.error ?? "Chained direct-tcpip bastion path"}
            badge={parsed.error ? "INVALID" : "PARSED"}
            badgeTone={parsed.error ? "danger" : "good"}
          />
        </View>

        <SectionCard
          title="Port Forwarding (-L / -R / -D)"
          subtitle="Local TCP forward, remote reverse tunnel, and dynamic RFC 1928 SOCKS5 proxy"
          badge={forwardMode().toUpperCase()}
          badgeTone="accent"
        >
          <Text class="text-xs text-muted-foreground">{forwardStatus()}</Text>
          <View class="flex-row flex-wrap gap-2">
            <PillButton
              label="Local (-L)"
              active={forwardMode() === "local"}
              onPress={() => forwardMode.set("local")}
            />
            <PillButton
              label="Remote (-R)"
              active={forwardMode() === "remote"}
              onPress={() => forwardMode.set("remote")}
            />
            <PillButton
              label="SOCKS5 (-D)"
              active={forwardMode() === "socks5"}
              onPress={() => forwardMode.set("socks5")}
            />
          </View>
          <View class="flex-row flex-wrap gap-2">
            <View class="min-w-[160px] flex-1">
              <Input
                testID="fwd-bind-host"
                value={bindHost()}
                placeholder="Bind host"
                onChange={({ value }) => bindHost.set(value)}
                class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
              />
            </View>
            <View class="w-24">
              <Input
                testID="fwd-bind-port"
                value={bindPort()}
                placeholder="Bind port"
                onChange={({ value }) => bindPort.set(value)}
                class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
              />
            </View>
            {forwardMode() !== "socks5" ? (
              <>
                <View class="min-w-[160px] flex-1">
                  <Input
                    testID="fwd-target-host"
                    value={targetHost()}
                    placeholder="Target host"
                    onChange={({ value }) => targetHost.set(value)}
                    class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
                  />
                </View>
                <View class="w-24">
                  <Input
                    testID="fwd-target-port"
                    value={targetPort()}
                    placeholder="Target port"
                    onChange={({ value }) => targetPort.set(value)}
                    class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
                  />
                </View>
              </>
            ) : null}
          </View>
          <View class="flex-row gap-2">
            <PillButton label="Start Tunnel" tone="primary" onPress={startForward} />
            {fwd ? <PillButton label="Stop Tunnel" tone="danger" onPress={stopForward} /> : null}
          </View>
        </SectionCard>

        <SectionCard
          title="ProxyJump Chain Analyzer"
          subtitle="Live parser for comma-separated OpenSSH ProxyJump bastion specifications"
          badge={`${parsed.hops.length} hops`}
          badgeTone={parsed.error ? "danger" : "good"}
        >
          <Input
            testID="proxy-jump-input"
            value={proxyJumpInput()}
            placeholder="e.g. ops@bastion.example.com:2200,relay.internal"
            onChange={({ value }) => proxyJumpInput.set(value)}
            class="h-8 rounded-lg border border-border bg-background px-3 text-xs font-mono text-foreground"
          />
          {parsed.error ? (
            <EmptyState message={`Parse error: ${parsed.error}`} />
          ) : parsed.hops.length === 0 ? (
            <EmptyState message="Direct connection (no ProxyJump hops)." />
          ) : (
            <View class="gap-2">
              {parsed.hops.map((hop, idx) => (
                <KeyValueRow
                  label={`Hop #${idx + 1} (direct-tcpip)`}
                  value={`${hop.user ? `${hop.user}@` : ""}${hop.host}:${hop.port}`}
                  mono
                />
              ))}
            </View>
          )}
        </SectionCard>
      </View>
    );
  };

  const renderContent = () => {
    switch (activeTab()) {
      case "config":
        return renderConfigTab();
      case "knownHosts":
        return renderKnownHostsTab();
      case "session":
        return renderSessionTab();
      case "sftp":
        return renderSftpTab();
      case "forwards":
        return renderForwardsTab();
    }
  };

  return (
    <View class="flex-1 bg-background">
      <View class="border-b border-border bg-card px-5 py-3.5 gap-2.5">
        <View class="flex-row flex-wrap items-center justify-between gap-2">
          <View class="gap-0.5 flex-1 min-w-[220px]">
            <Text class="text-lg font-semibold text-foreground">SSHv2 Pure-Rust Console</Text>
            <Text class="text-xs text-muted-foreground">
              {`Engine: ${info.name} ${info.version} · ${info.protocol} · Pure Rust: ${info.pureRust ? "Yes" : "No"}`}
            </Text>
          </View>
          <View class="flex-row flex-wrap items-center gap-2">
            <Badge label={sessionHandle() ? "CONNECTED" : "SANDBOX"} tone={sessionHandle() ? "good" : "accent"} />
            <PillButton
              label={`Policy: ${hostPolicy()}`}
              tone={policyTone(hostPolicy())}
              onPress={cyclePolicy}
            />
          </View>
        </View>
        <View class="flex-row flex-wrap gap-1.5">
          {info.features.map((feat) => (
            <Badge label={feat} tone="neutral" />
          ))}
        </View>
      </View>

      {isCompact() ? (
        <View class="flex-1">
          <View class="border-b border-border bg-card/60 px-4 py-2">
            <View class="flex-row flex-wrap gap-1.5">
              {tabs().map((tab) => (
                <NavItem
                  label={tab.label}
                  count={tab.count}
                  active={activeTab() === tab.id}
                  compact
                  onPress={() => activeTab.set(tab.id)}
                />
              ))}
            </View>
          </View>
          <Scroll class="flex-1">
            <View class="p-4 pb-[env(safe-area-inset-bottom)]">{renderContent()}</View>
          </Scroll>
        </View>
      ) : (
        <View class="flex-1 flex-row">
          <View class="w-56 border-r border-border bg-card/50 p-3 gap-1.5">
            <Text class="px-2 pb-1 text-[11px] font-semibold text-muted-foreground">WORKBENCH</Text>
            {tabs().map((tab) => (
              <NavItem
                label={tab.label}
                count={tab.count}
                active={activeTab() === tab.id}
                compact={false}
                onPress={() => activeTab.set(tab.id)}
              />
            ))}
          </View>
          <Scroll class="flex-1">
            <View class="p-5">{renderContent()}</View>
          </Scroll>
        </View>
      )}
    </View>
  );
}

mount(() => (
  <Window id="main" title="libsshc · nsh-ssh Workbench" width={1080} height={740}>
    {App}
  </Window>
));
