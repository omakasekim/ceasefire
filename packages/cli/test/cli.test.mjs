import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, rm, writeFile, readFile, mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import * as asar from "@electron/asar";

import { AuditLedger } from "../../core/src/index.js";

const execFileAsync = promisify(execFile);
const CLI_PATH = resolve("packages/cli/dist/cli.js");

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      encoding: "utf-8",
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: err.code ?? 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

describe("@ceasefire/cli: End-to-End Subcommands (--json, --sarif, verify, inspect-waf, bench)", () => {
  it("supports --version, --help, visualize, and bench --json", async () => {
    const ver = await runCli(["--version"]);
    assert.equal(ver.code, 0);
    assert.equal(ver.stdout.trim(), "ceasefire 0.2.0");

    const help = await runCli(["--help"]);
    assert.equal(help.code, 0);
    assert.ok(help.stdout.includes("ceasefire verify"));
    assert.ok(help.stdout.includes("ceasefire bench"));

    const vis = await runCli(["visualize", "--json"]);
    assert.equal(vis.code, 0);
    const visJson = JSON.parse(vis.stdout);
    assert.equal(visJson.version, "0.2.0");
    assert.equal(visJson.events.length, 5);

    const bench = await runCli(["bench", "--iterations", "50", "--json"]);
    assert.equal(bench.code, 0);
    const benchJson = JSON.parse(bench.stdout);
    assert.equal(benchJson.iterations, 50);
    assert.equal(benchJson.benchmarks.length, 7);
    assert.ok(benchJson.benchmarks.every((b) => b.opsPerSec > 0));
  });

  it("runs extract -> verify (--asar and --manifest) -> tamper detection end to end", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-cli-e2e-"));
    try {
      const srcDir = join(workDir, "src");
      const outDir = join(workDir, "unpacked");
      const asarPath = join(workDir, "sample.asar");
      const manifestPath = join(workDir, "manifest.json");
      await mkdir(srcDir, { recursive: true });
      await writeFile(join(srcDir, "app.js"), "export const safe = true;\n");

      await asar.createPackage(srcDir, asarPath);

      const verifyAsar = await runCli(["verify", "--asar", asarPath, "--json"]);
      assert.equal(verifyAsar.code, 0);
      assert.equal(JSON.parse(verifyAsar.stdout).valid, true);

      const ext = await runCli([
        "extract",
        "--input",
        asarPath,
        "--target",
        outDir,
        "--manifest",
        manifestPath,
        "--json",
      ]);
      assert.equal(ext.code, 0);
      const extJson = JSON.parse(ext.stdout);
      assert.equal(extJson.totalFiles, 1);

      const verifyOk = await runCli(["verify", "--input", outDir, "--manifest", manifestPath, "--json"]);
      assert.equal(verifyOk.code, 0);
      assert.equal(JSON.parse(verifyOk.stdout).valid, true);

      // Tamper extracted file and re-verify -> exit code 2
      await writeFile(join(outDir, "app.js"), "export const safe = false;\n");
      const verifyFail = await runCli(["verify", "--input", outDir, "--manifest", manifestPath, "--json"]);
      assert.equal(verifyFail.code, 2);
      assert.equal(JSON.parse(verifyFail.stdout).valid, false);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("audits targets with --sarif, --deterministic, --output, verifies audit ledgers, and runs inspect-waf", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-cli-audit-"));
    try {
      const badDir = join(workDir, "bad");
      const sarifOut = join(workDir, "report.sarif.json");
      const ledgerFile = join(workDir, "ledger.json");
      await mkdir(badDir, { recursive: true });
      await writeFile(join(badDir, "main.js"), "const w = { nodeIntegration: true };\n");

      const audit = await runCli([
        "audit",
        "--input",
        badDir,
        "--sarif",
        "--deterministic",
        "--output",
        sarifOut,
      ]);
      assert.equal(audit.code, 2);
      const sarif = JSON.parse(await readFile(sarifOut, "utf-8"));
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].results[0].ruleId, "CF-ELEC-001");

      // Audit ledger verification CLI
      const ledger = new AuditLedger("cli-secret");
      ledger.append("GRANT_REGISTERED", "op", { grantId: "g1" }, 1000);
      ledger.append("ACCESS_ALLOWED", "worker", { resource: "edge/kv" }, 1001);
      await writeFile(ledgerFile, ledger.toJSON(), "utf-8");

      const vLedgerOk = await runCli(["verify", "--ledger", ledgerFile, "--hmac-secret", "cli-secret", "--json"]);
      assert.equal(vLedgerOk.code, 0);
      assert.equal(JSON.parse(vLedgerOk.stdout).valid, true);

      const vLedgerBad = await runCli(["verify", "--ledger", ledgerFile, "--hmac-secret", "wrong", "--json"]);
      assert.equal(vLedgerBad.code, 2);
      assert.equal(JSON.parse(vLedgerBad.stdout).valid, false);

      // inspect-waf CLI
      const waf = await runCli([
        "inspect-waf",
        "--headers",
        '{"server":"cloudflare","cf-mitigated":"challenge"}',
        "--status",
        "403",
        "--body",
        "<html>__cf_chl_opt</html>",
        "--json",
      ]);
      assert.equal(waf.code, 0);
      const wafJson = JSON.parse(waf.stdout);
      assert.equal(wafJson.telemetry.vendor, "cloudflare");
      assert.equal(wafJson.telemetry.isBlocked, true);
      assert.match(wafJson.fingerprint.fnv64, /^[0-9a-f]{16}$/);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });
});
