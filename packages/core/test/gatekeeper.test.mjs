import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { AuditLedger, GatekeeperMesh, SandboxEnvironment, isPrivateOrReservedHost, verifyLedger } from "../src/index.js";

const mesh = () => new GatekeeperMesh({ now: () => 1000, deterministicIds: true });

describe("Two-phase actions", () => {
  it("does not let the proposer approve its own action", () => {
    const m = mesh();
    const action = m.proposeAction("db/drop", { table: "users" }, () => "ok");
    action.status = "APPROVED";
    m.getAction(action.actionId).status = "APPROVED";
    m.getPendingActions()[0].status = "APPROVED";
    m.getActionJournal()[0].status = "APPROVED";
    assert.throws(() => m.commitAction(action.actionId, () => assert.fail("executed")), /must be APPROVED/);
  });

  it("executes exactly the parameters that were approved", () => {
    const m = mesh();
    const parameters = { path: "/tmp/a", nested: { force: false } };
    const action = m.proposeAction("fs/delete", parameters, (p) => {
      p.path = "/simulator";
    });
    parameters.path = "/";
    action.parameters.nested.force = true;
    m.resolveAction(action.actionId, true).parameters.path = "/etc";
    let used;
    m.commitAction(action.actionId, (p) => {
      used = p;
    });
    assert.deepEqual(used, { path: "/tmp/a", nested: { force: false } });
  });

  it("records no committed result before the commit, and replays independent of key order", () => {
    const m = mesh();
    const a = m.proposeAction("kv/set", {}, () => ({ a: 1, b: 2 }));
    assert.equal("committedResult" in m.resolveAction(a.actionId, true), false);
    assert.equal(m.replayActions({ "kv/set": () => ({ b: 2, a: 1 }) })[0].matchesSimulated, true);
    m.commitAction(a.actionId, () => ({ a: 1, b: 3 }));
    assert.equal(m.replayActions({ "kv/set": () => ({ b: 3, a: 1 }) })[0].matchesCommitted, true);
    const b = m.proposeAction("constructor", {}, () => 1);
    m.resolveAction(b.actionId, true);
    assert.equal(m.replayActions({})[1].replayed, false);
  });
});

describe("Capability rules", () => {
  it("rejects grants without a valid end and rules with an unknown privilege", () => {
    const m = mesh();
    for (const expiresAtMs of [Number.NaN, undefined, "2030"]) {
      assert.throws(() => m.registerGrant({ resourcePattern: "a", privilege: "READ", expiresAtMs }), /expiresAtMs/);
    }
    assert.throws(() => m.registerDenyRule({ resourcePattern: "a", privilege: "read" }), /Unknown privilege/);
  });

  it("does not treat an expired grant as valid when the clock value is not a number", () => {
    const m = mesh();
    m.registerGrant({ resourcePattern: "a", privilege: "READ", expiresAtMs: 500 });
    assert.equal(m.checkAccess("a", "READ", { nowMs: Number.NaN }), false);
  });

  it("covers everything below a deny pattern that ends in a wildcard", () => {
    const m = mesh();
    m.registerGrant({ resourcePattern: "**", privilege: "ADMIN", expiresAtMs: 5000 });
    m.registerDenyRule({ resourcePattern: "*/secrets/*", privilege: "READ" });
    assert.equal(m.checkAccess("eu/secrets/a", "READ"), false);
    assert.equal(m.checkAccess("eu/secrets/a/b", "READ"), false);
    assert.equal(m.checkAccess("eu/public/a", "READ"), true);
  });

  it("matches wildcards exactly and without backtracking", () => {
    const m = mesh();
    const allowed = (pattern, resource) => {
      const grant = m.registerGrant({ resourcePattern: pattern, privilege: "READ", expiresAtMs: 5000 });
      const result = m.checkAccess(resource, "READ");
      m.revokeGrant(grant.grantId);
      return result;
    };
    assert.equal(allowed("a/*/c", "a/b/c"), true);
    assert.equal(allowed("a/*/c", "a/b/b/c"), false);
    assert.equal(allowed("a/**/c", "a/b/b/c"), true);
    assert.equal(allowed("*.js*", "a+js"), false);
    const start = performance.now();
    assert.equal(allowed(`${"*a".repeat(40)}*b`, "a".repeat(500)), false);
    assert.ok(performance.now() - start < 1000);
  });
});

describe("Ledger and sandbox", () => {
  it("verifies its own entries without a payload and notices a cut end", () => {
    const ledger = new AuditLedger("k");
    ledger.append("CUSTOM", "a", undefined, 1);
    ledger.append("CUSTOM", "a", { n: 1 }, 2);
    assert.deepEqual(ledger.verify().errors, []);
    const cut = ledger.getEntries().slice(0, 1);
    assert.equal(verifyLedger(cut, "k").valid, true);
    assert.equal(verifyLedger(cut, "k", ledger.getLatestHash()).valid, false);
  });

  it("recognises reserved addresses in Unicode, encoded, translated and documentation form", () => {
    for (const host of ["１２７.0.0.1", "127。0。0。1", "127%2e0.0.1", "::ffff:0:127.0.0.1", "64:ff9b:1::1", "2001:db8::1", "192.0.2.1"]) {
      assert.equal(isPrivateOrReservedHost(host), true, host);
    }
    for (const host of ["bücher.de", "한국.kr", "a_b.example.com"]) assert.equal(isPrivateOrReservedHost(host), false, host);
  });

  it("removes every loader and interpreter variable", () => {
    const env = { LD_AUDIT: "x", DYLD_FALLBACK_LIBRARY_PATH: "x", BASH_ENV: "x", NODE_PATH: "x", "BASH_FUNC_ls%%": "x", HOME: "/h" };
    assert.deepEqual(new SandboxEnvironment().sanitizeEnvironment(env), { HOME: "/h" });
  });
});
