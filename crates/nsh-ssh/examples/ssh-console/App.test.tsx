import { expect, open, test } from "nsh/test";

test("resolves ssh_config wildcards, ProxyJump chains, known_hosts SHA-256 fingerprints, SFTP planner, port forwards, and capability-gated connect", async () => {
  const app = await open("./App.tsx", { platform: "linux", width: 1080, height: 740 });

  await app.waitFor("text:SSHv2 Pure-Rust Console");
  expect(app.texts().some((t) => t.includes("Engine: libsshc") && t.includes("Pure Rust: Yes"))).toBe(true);
  expect(app.texts().some((t) => t === "Target: deploy@10.42.0.10:2222")).toBe(true);
  expect(
    app
      .texts()
      .some((t) => t.includes("ProxyJump Hops (2): ops@bastion.example.com:2200 -> relay.internal:22")),
  ).toBe(true);

  // Switch to wildcard staging alias
  await app.press("Staging Wildcard");
  await app.waitFor("text:Target: sre@api.staging.internal.corp.example:2202");
  expect(app.texts().some((t) => t === "ProxyJump Hops (0): Direct connection")).toBe(true);

  // Switch to negated staging alias (falls back to Host *)
  await app.press("Negated DB");
  await app.waitFor("text:Target: admin@db.staging.internal:22");

  // Cycle host key policy
  await app.press("Policy: strict");
  await app.waitFor("text:Policy: acceptNew");
  await app.press("Policy: acceptNew");
  await app.waitFor("text:Policy: insecure");

  // Inspect parsed known_hosts & SHA-256 fingerprints
  await app.press("Known Hosts");
  await app.waitFor("text:Parsed Known Hosts (4)");
  expect(app.texts().some((t) => t.startsWith("SHA256:"))).toBe(true);
  expect(app.texts().some((t) => t.includes("@revoked old.internal"))).toBe(true);

  // Inspect SFTP & Resumable Transfer tab
  await app.press("SFTP Transfer");
  await app.waitFor("text:SFTP Resumable Transfer Planner");
  await app.press("Resume: ON");
  await app.waitFor("text:Resume: OFF");

  // Inspect Port Forwards (-L/-R/-D) & ProxyJump tab
  await app.press("Port Forwards");
  await app.waitFor("text:Port Forwarding (-L / -R / -D)");
  await app.press("SOCKS5 (-D)");
  await app.waitFor("text:-D SOCKS5");
  expect(app.texts().some((t) => t === "ops@bastion.example.com:2200")).toBe(true);

  // Open Session tab and verify capability sandbox blocks ungranted socket connect cleanly
  await app.press("Session");
  await app.waitFor("text:Live Session Control");
  await app.press("Connect");
  await app.waitUntil(
    () => app.texts().some((t) => t.startsWith("Blocked/Failed:") && t.includes("capabilities.network.sockets")),
    { timeout: 5000 },
  );
});
