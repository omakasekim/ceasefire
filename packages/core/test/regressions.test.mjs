import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { GatekeeperMesh, SandboxEnvironment, isPrivateOrReservedHost } from "../src/index.js";

describe("@ceasefire/core regressions (0.3.0)", () => {
  it("classifies hex IPv4-mapped, expanded, embedded and short-form loopback/private hosts as reserved", () => {
    const urlHost = new URL("http://[::ffff:127.0.0.1]/").hostname; // WHATWG URL normalizes to [::ffff:7f00:1]
    for (const host of [
      urlHost,
      "::ffff:7f00:1",
      "::ffff:a9fe:a9fe", // 169.254.169.254
      "0:0:0:0:0:0:0:1",
      "0000::0001",
      "::127.0.0.1",
      "64:ff9b::7f00:1",
      "2002:7f00:1::",
      "fe80::1%eth0",
      "fec0::1",
      "ff02::1",
      "zz::1",
      "127.1",
      "127.0.1",
      "0x7f.1",
      "localhost.",
      "127.0.0.1.",
      "LOCALHOST..",
      "224.0.0.1",
      "255.255.255.255",
      "198.18.0.1",
      "192.0.0.8",
    ]) {
      assert.equal(isPrivateOrReservedHost(host), true, `Expected '${host}' to be private/reserved`);
    }
    for (const host of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:808:808", "api.example.com", "example.com.", "1.2.3.4.example.com"]) {
      assert.equal(isPrivateOrReservedHost(host), false, `Expected '${host}' to be public`);
    }
  });

  it("rejects a dangling symlink that would create a file outside the sandbox", async () => {
    const root = await mkdtemp(join(tmpdir(), "cf-root-"));
    const outside = await mkdtemp(join(tmpdir(), "cf-out-"));
    try {
      const link = join(root, "evil");
      await symlink(join(outside, "created-later.txt"), link);
      const env = new SandboxEnvironment({ allowedRoots: [root] });
      assert.throws(() => env.validateRealPath(link), /symlink escape violation/);
      assert.throws(() => env.validateRealPath(join(link, "child.txt")), /symlink escape violation/);

      // A dangling link that stays inside the root is fine
      const inner = join(root, "inner");
      await symlink(join(root, "not-yet.txt"), inner);
      assert.doesNotThrow(() => env.validateRealPath(inner));

      // Symlink loops fail closed instead of recursing forever
      await symlink(join(root, "loop-b"), join(root, "loop-a"));
      await symlink(join(root, "loop-a"), join(root, "loop-b"));
      assert.throws(() => env.validateRealPath(join(root, "loop-a")), /symlink/);
    } finally {
      await rm(root, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  it("allows entries whose names merely start with '..' inside a root", async () => {
    const root = await mkdtemp(join(tmpdir(), "cf-dots-"));
    try {
      await mkdir(join(root, "..cache"));
      const env = new SandboxEnvironment({ allowedRoots: [root] });
      assert.doesNotThrow(() => env.validateFileSystemAccess(join(root, "..cache", "x")));
      assert.doesNotThrow(() => env.validateRealPath(join(root, "..cache", "x")));
      assert.throws(() => env.validateFileSystemAccess(join(root, "..", "x")), /outside authorized sandboxes/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("does not let empty path segments slip past explicit deny rules", () => {
    const now = 1_700_000_000_000;
    const mesh = new GatekeeperMesh({ now: () => now, deterministicIds: true });
    mesh.registerGrant({ resourcePattern: "edge/kv/**", privilege: "ADMIN", expiresAtMs: now + 10_000 });
    mesh.registerDenyRule({ resourcePattern: "edge/kv/secrets/*", privilege: "READ" });
    mesh.registerDenyRule({ resourcePattern: "edge/kv/root", privilege: "READ" });

    assert.equal(mesh.checkAccess("edge/kv/secrets/token", "READ"), false);
    assert.equal(mesh.checkAccess("edge/kv//secrets/token", "READ"), false);
    assert.equal(mesh.checkAccess("edge/kv/root/", "READ"), false);
    assert.equal(mesh.checkAccess("edge/kv/public/a", "READ"), true);
    assert.throws(() => mesh.registerGrant({ resourcePattern: "edge//kv/*", privilege: "READ", expiresAtMs: now + 1 }));
  });
});

import { AuditLedger, canonicalJson, verifyLedger } from "../src/index.js";
import { createHash } from "node:crypto";

describe("@ceasefire/core canonicalJson and ledger regressions (0.3.0)", () => {
  it("matches JSON.stringify semantics for undefined in arrays, functions and toJSON values", () => {
    const value = { list: [1, undefined, () => 1], when: new Date(0), skip: undefined, fn: () => 1, nested: { toJSON: () => ({ b: 2, a: 1 }) } };
    const out = canonicalJson(value);
    assert.deepEqual(JSON.parse(out), JSON.parse(JSON.stringify(value)));
    assert.equal(out, '{"list":[1,null,null],"nested":{"a":1,"b":2},"when":"1970-01-01T00:00:00.000Z"}');
    assert.equal(canonicalJson([undefined]), "[null]");
  });

  it("appends payloads containing Dates and sparse arrays without throwing, and they verify", () => {
    const ledger = new AuditLedger("k");
    const entry = ledger.append("CUSTOM", "a", { at: new Date(1000), list: [undefined, 2] }, 5);
    assert.deepEqual(entry.payload, { at: "1970-01-01T00:00:01.000Z", list: [null, 2] });
    assert.equal(ledger.verify().valid, true);
  });

  it("keeps the entry hash preimage byte-identical to canonicalJson of the entry fields", () => {
    const ledger = new AuditLedger();
    const payloads = [{}, { z: 1, a: [3, { y: "\u2028", x: -0 }] }, { s: "quote\"back\\slash" }];
    payloads.forEach((p, i) => ledger.append("CUSTOM", `actor-${i}`, p, 1000 + i));
    const entries = ledger.getEntries();
    let prev = "0".repeat(64);
    entries.forEach((e, i) => {
      const preimage = canonicalJson({ seq: i, timestampMs: 1000 + i, eventType: "CUSTOM", actor: `actor-${i}`, payload: payloads[i], prevHash: prev });
      assert.equal(e.entryHash, createHash("sha256").update(preimage).digest("hex"));
      prev = e.entryHash;
    });
    assert.equal(verifyLedger(entries).valid, true);
  });
});
