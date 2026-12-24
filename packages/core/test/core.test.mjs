import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
  AuditLedger,
  CEASEFIRE_VERSION,
  GENESIS_HASH,
  GatekeeperMesh,
  SandboxEnvironment,
  canonicalJson,
  isPrivateOrReservedHost,
  verifyLedger,
} from "../src/index.js";

describe("@ceasefire/core: GatekeeperMesh, AuditLedger, and SandboxEnvironment", () => {
  it("exports version 0.4.0 and deterministic canonicalJson", () => {
    assert.equal(CEASEFIRE_VERSION, "0.4.0");
    const a = canonicalJson({ z: 1, a: { d: 4, b: [3, { y: 2, x: 1 }] } });
    const b = canonicalJson({ a: { b: [3, { x: 1, y: 2 }], d: 4 }, z: 1 });
    assert.equal(a, b);
  });

  it("enforces subject scoping, explicit deny precedence, revocation, and usage quotas", () => {
    let now = 1_700_000_000_000;
    const mesh = new GatekeeperMesh({ now: () => now, deterministicIds: true, hmacSecret: "k1" });

    const grant = mesh.registerGrant({
      resourcePattern: "edge/kv/**",
      privilege: "WRITE",
      expiresAtMs: now + 10_000,
      subject: "worker-alpha",
      maxUses: 2,
    });
    assert.equal(grant.grantId, "grant_00000001");

    // Subject isolation
    assert.equal(mesh.checkAccess("edge/kv/public/a", "READ", { subject: "worker-beta" }), false);
    assert.equal(mesh.checkAccess("edge/kv/public/a", "WRITE", { subject: "worker-alpha", consume: true }), true);
    assert.equal(mesh.checkAccess("edge/kv/public/a", "ADMIN", { subject: "worker-alpha" }), false);

    // Explicit deny overrides wildcard allow (deny WRITE blocks WRITE/EXECUTE/ADMIN, leaves READ)
    const deny = mesh.registerDenyRule({
      resourcePattern: "edge/kv/protected/*",
      privilege: "WRITE",
      subject: "worker-alpha",
      reason: "read-only namespace",
    });
    const writeDenied = mesh.evaluateAccess("edge/kv/protected/cfg", "WRITE", { subject: "worker-alpha" });
    assert.equal(writeDenied.allowed, false);
    assert.equal(writeDenied.matchedDenyRuleId, deny.ruleId);

    // READ still allowed and consumes 2nd use
    const readAllowed = mesh.evaluateAccess("edge/kv/protected/cfg", "READ", {
      subject: "worker-alpha",
      consume: true,
    });
    assert.equal(readAllowed.allowed, true);
    assert.equal(readAllowed.matchedGrantId, grant.grantId);

    // 3rd use exhausted by maxUses=2
    assert.equal(mesh.checkAccess("edge/kv/public/b", "READ", { subject: "worker-alpha", consume: true }), false);

    // Fresh grant revoked explicitly
    const grant2 = mesh.registerGrant({
      resourcePattern: "edge/db/*",
      privilege: "EXECUTE",
      expiresAtMs: now + 10_000,
      subject: "worker-alpha",
    });
    assert.equal(mesh.checkAccess("edge/db/query", "EXECUTE", { subject: "worker-alpha" }), true);
    mesh.revokeGrant(grant2.grantId, "compromised_token");
    assert.equal(mesh.checkAccess("edge/db/query", "EXECUTE", { subject: "worker-alpha" }), false);

    // Expiry pruning
    mesh.registerGrant({
      resourcePattern: "edge/tmp/*",
      privilege: "READ",
      expiresAtMs: now + 1_000,
      subject: "worker-alpha",
    });
    now += 2_000;
    assert.equal(mesh.checkAccess("edge/tmp/x", "READ", { subject: "worker-alpha" }), false);
    assert.equal(mesh.pruneExpiredGrants(), 1);

    // Audit trail integrity
    const verified = mesh.verifyAuditTrail("k1");
    assert.equal(verified.valid, true);
    assert.ok(verified.checkedEntries >= 10);
  });

  it("rejects hostile capability resource identifiers (traversal, NUL, backslash, wildcard)", () => {
    const mesh = new GatekeeperMesh();
    mesh.registerGrant({
      resourcePattern: "*",
      privilege: "ADMIN",
      expiresAtMs: Date.now() + 60_000,
    });

    for (const hostile of [
      "edge/../admin",
      "edge/./secret",
      "edge/file\0.txt",
      "edge\\windows\\path",
      "edge/bad\nline",
      "edge/wild*",
      "",
    ]) {
      const decision = mesh.evaluateAccess(hostile, "READ");
      assert.equal(decision.allowed, false, `Expected hostile resource '${JSON.stringify(hostile)}' to be rejected`);
    }
  });

  it("supports two-phase commit and deterministic replay of approved actions", () => {
    const fixedNow = 1_700_000_100_000;
    const mesh = new GatekeeperMesh({ now: () => fixedNow, deterministicIds: true });

    const a1 = mesh.proposeAction("kv/set", { k: "rate", v: 10 }, (p) => ({ ok: true, applied: p }), "op1");
    const a2 = mesh.proposeAction("kv/del", { k: "stale" }, (p) => ({ deleted: p.k }), "op1");

    mesh.resolveAction(a1.actionId, true);
    mesh.commitAction(a1.actionId, (p) => ({ ok: true, applied: p }));
    mesh.resolveAction(a2.actionId, false);

    const replay = mesh.replayActions({
      "kv/set": (p) => ({ ok: true, applied: p }),
      "kv/del": (p) => ({ deleted: p.k }),
    });

    assert.equal(replay.length, 2);
    assert.equal(replay[0].replayed, true);
    assert.equal(replay[0].matchesCommitted, true);
    assert.equal(replay[1].replayed, false);
    assert.equal(replay[1].status, "REJECTED");
  });

  it("detects audit ledger tampering (payload edit, reorder, deletion, wrong HMAC)", () => {
    const secret = "audit-signing-key";
    const ledger = new AuditLedger(secret);
    ledger.append("GRANT_REGISTERED", "admin", { grantId: "g1" }, 1000);
    ledger.append("ACCESS_ALLOWED", "worker", { resource: "r1" }, 1001);
    ledger.append("GRANT_REVOKED", "admin", { grantId: "g1" }, 1002);

    assert.equal(ledger.verify(secret).valid, true);
    assert.equal(ledger.verify("wrong-secret").valid, false);
    assert.notEqual(ledger.getLatestHash(), GENESIS_HASH);

    // Payload tamper
    const tamperedPayload = ledger.getEntries();
    tamperedPayload[1].payload.resource = "r2";
    assert.equal(verifyLedger(tamperedPayload, secret).valid, false);

    // Deletion tamper
    const deletedEntry = ledger.getEntries();
    deletedEntry.splice(1, 1);
    assert.equal(verifyLedger(deletedEntry, secret).valid, false);

    // Reorder tamper
    const reordered = ledger.getEntries();
    [reordered[0], reordered[1]] = [reordered[1], reordered[0]];
    assert.equal(verifyLedger(reordered, secret).valid, false);
  });

  it("blocks symlink escapes, NUL paths, SSRF/obfuscated private IPs, and dangerous env vars", async () => {
    const sandboxRoot = await mkdtemp(join(tmpdir(), "ceasefire-core-box-"));
    const outsideDir = await mkdtemp(join(tmpdir(), "ceasefire-core-outside-"));

    try {
      const secretFile = join(outsideDir, "secret.txt");
      await writeFile(secretFile, "classified");
      const escapeLink = join(sandboxRoot, "escape-link");
      await symlink(secretFile, escapeLink);

      const env = new SandboxEnvironment({
        allowedRoots: [sandboxRoot],
        allowOutboundNetwork: true,
        allowedEgressHosts: ["api.example.com", "*.trusted.org"],
        blockPrivateEgress: true,
        maxMemoryBytes: 1024 * 1024,
      });

      // Normal file inside sandbox works
      assert.doesNotThrow(() => env.validateFileSystemAccess(join(sandboxRoot, "ok.js")));
      // Symlink pointing outside is caught by validateRealPath
      assert.throws(() => env.validateRealPath(escapeLink), /symlink escape violation/);
      // NUL byte rejected
      assert.throws(() => env.validateFileSystemAccess(join(sandboxRoot, "bad\0.js")), /NUL or control/);
      // strictRoots fail-closed
      const strictEmpty = new SandboxEnvironment({ allowedRoots: [], strictRoots: true });
      assert.throws(() => strictEmpty.validateFileSystemAccess("/tmp/any"), /strictRoots/);

      // SSRF & obfuscated IP blocking
      for (const badHost of [
        "127.0.0.1",
        "localhost",
        "sub.localhost",
        "169.254.169.254",
        "metadata.google.internal",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "2130706433", // 127.0.0.1 decimal
        "0x7f000001", // 127.0.0.1 hex
        "0177.0.0.1", // 127.0.0.1 octal
      ]) {
        assert.equal(isPrivateOrReservedHost(badHost), true, `Expected '${badHost}' to be classified private/reserved`);
        assert.throws(() => env.validateNetworkEgress(badHost), /private or reserved/);
      }

      // Allowlisted public hosts succeed; unlisted public hosts fail
      assert.doesNotThrow(() => env.validateNetworkEgress("api.example.com"));
      assert.doesNotThrow(() => env.validateNetworkEgress("edge.trusted.org"));
      assert.throws(() => env.validateNetworkEgress("evil.attacker.net"), /not in allowedEgressHosts/);

      // Memory budget
      assert.doesNotThrow(() => env.assertMemoryBudget(512 * 1024));
      assert.throws(() => env.assertMemoryBudget(2 * 1024 * 1024), /exceeds maxMemoryBytes/);

      // Environment sanitization
      const cleanEnv = env.sanitizeEnvironment({
        PATH: "/usr/bin",
        ELECTRON_RUN_AS_NODE: "1",
        NODE_OPTIONS: "--require=/tmp/evil.js",
        LD_PRELOAD: "/tmp/hook.so",
        DYLD_INSERT_LIBRARIES: "/tmp/hook.dylib",
        SAFE_VAR: "ok",
      });
      assert.deepEqual(cleanEnv, { PATH: "/usr/bin", SAFE_VAR: "ok" });
    } finally {
      await rm(sandboxRoot, { recursive: true, force: true });
      await rm(outsideDir, { recursive: true, force: true });
    }
  });
});
