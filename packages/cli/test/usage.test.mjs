import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

import { AuditLedger } from "../../core/src/index.js";
import { runAttackSimulation } from "../src/simulation.js";

const { CEASEFIRE_HMAC_SECRET: _unused, ...env } = process.env;
const run = (...args) => spawnSync(process.execPath, [resolve("packages/cli/src/cli.js"), ...args], { encoding: "utf-8", env });

describe("Command line", () => {
  it("rejects mistyped and incomplete options instead of checking less", () => {
    for (const args of [
      ["audit", "--input", "packages/waf/src", "--strickt"],
      ["audit", "--input", "packages/waf/src", "--hmac-secret", "--json"],
      ["audit", "packages/waf/src"],
      ["verify", "--ledger", "x.json", "--hmac-secret"],
      ["verify", "--asar", "a", "--ledger", "b"],
      ["inspect-waf", "--headers", "{}", "--status", "403abc"],
      ["inspect-waf", "--headers", "null"],
      ["constructor"],
    ]) {
      assert.equal(run(...args).status, 1, args.join(" "));
    }
  });

  it("fails files that are no ledger or manifest, and ledgers that were cut", () => {
    const dir = mkdtempSync(join(tmpdir(), "ceasefire-usage-"));
    try {
      const file = join(dir, "l.json");
      writeFileSync(file, "{}");
      assert.equal(run("verify", "--ledger", file).status, 1);
      assert.equal(run("verify", "--input", dir, "--manifest", file).status, 1);

      const ledger = new AuditLedger();
      ledger.append("CUSTOM", "a", {}, 1);
      ledger.append("CUSTOM", "a", {}, 2);
      const saved = JSON.parse(ledger.toJSON());
      writeFileSync(file, JSON.stringify(saved));
      assert.equal(run("verify", "--ledger", file).status, 0);
      writeFileSync(file, JSON.stringify({ ...saved, entries: saved.entries.slice(0, 1) }));
      assert.equal(run("verify", "--ledger", file).status, 2);
      writeFileSync(file, JSON.stringify(saved.entries.slice(0, 1)));
      assert.equal(run("verify", "--ledger", file, "--head", saved.headHash).status, 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("signs a report and verifies it", () => {
    const dir = mkdtempSync(join(tmpdir(), "ceasefire-report-"));
    try {
      const file = join(dir, "r.json");
      assert.equal(run("audit", "--input", "packages/waf/src", "--output", file, "--hmac-secret", "k").status, 0);
      assert.equal(run("verify", "--report", file, "--hmac-secret", "k").status, 0);
      assert.equal(run("verify", "--report", file, "--hmac-secret", "x").status, 2);
      assert.equal(run("verify", "--report", file).status, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports what the simulated attacks really did", async () => {
    const events = await runAttackSimulation();
    assert.equal(events.length, 5);
    assert.ok(events.every((e) => e.status !== "BREACHED" && e.details));
  });
});
