import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import * as asar from "@electron/asar";

import {
  analyzeUnpackedAst,
  auditApplication,
  buildFuseWirePayload,
  extractAsarArchive,
  inspectElectronFuses,
  toSarifReport,
  verifyAsarHeaderIntegrity,
  verifyAttestation,
  verifyManifest,
} from "../src/index.js";

async function inTemp(run) {
  const dir = await mkdtemp(join(tmpdir(), "ceasefire-test-audit-"));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function archive(header, payload = "") {
  const json = Buffer.from(JSON.stringify(header));
  const padded = Math.ceil(json.length / 4) * 4;
  const out = Buffer.alloc(16 + padded + payload.length);
  out.writeUInt32LE(4, 0);
  out.writeUInt32LE(8 + padded, 4);
  out.writeUInt32LE(4 + padded, 8);
  out.writeUInt32LE(json.length, 12);
  json.copy(out, 16);
  out.write(payload, 16 + padded);
  return out;
}

describe("Electron fuses", () => {
  // The layout as @electron/fuses writes it: sentinel, version, length, state bytes.
  const wire = (states) =>
    Buffer.concat([Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"), Buffer.from([1, states.length]), Buffer.from(states)]);

  it("reads the real Electron wire", () =>
    inTemp(async (dir) => {
      const file = join(dir, "electron");
      await writeFile(file, Buffer.concat([Buffer.alloc(100), wire("010011001"), Buffer.alloc(9)]));
      const good = await inspectElectronFuses(file);
      assert.deepEqual(good.violations, []);
      assert.equal(good.fuses.onlyLoadAppFromAsar.state, "enabled");

      await writeFile(file, wire("101100r1"));
      const weak = await inspectElectronFuses(file);
      assert.equal(weak.violations.length, 5);
      assert.equal(weak.fuses.onlyLoadAppFromAsar.enabled, false);
      assert.equal(weak.fuses.loadBrowserProcessSpecificV8Snapshot.state, "removed");
      assert.equal(weak.fuses.wasmTrapHandlers.state, "absent");
    }));

  it("fails a universal binary with one weak architecture, whichever it is", () =>
    inTemp(async (dir) => {
      const file = join(dir, "electron");
      const strong = buildFuseWirePayload();
      const weak = buildFuseWirePayload({ runAsNode: true });
      for (const parts of [[strong, weak], [weak, strong]]) {
        await writeFile(file, Buffer.concat(parts));
        const report = await inspectElectronFuses(file);
        assert.equal(report.wireCount, 2);
        assert.equal(report.allSecurityCriticalPassing, false);
        assert.equal(report.fuses.runAsNode.enabled, true);
      }
    }));

  it("finds the framework of an application bundle, also under another name", () =>
    inTemp(async (dir) => {
      const app = join(dir, "X.app");
      const framework = join(app, "Contents", "Frameworks", "Renamed Framework.framework");
      await mkdir(framework, { recursive: true });
      await writeFile(join(framework, "Renamed Framework"), buildFuseWirePayload());
      assert.equal((await inspectElectronFuses(app)).allSecurityCriticalPassing, true);
      assert.equal((await inspectElectronFuses(join(app, "Contents", "MacOS", "X"))).fusesFound, true);
    }));
});

describe("ASAR archives", () => {
  it("detects changed content through the block hashes in the header", () =>
    inTemp(async (dir) => {
      await mkdir(join(dir, "src"));
      await writeFile(join(dir, "src", "a.js"), "const token = 1111;");
      await writeFile(join(dir, "src", "empty.js"), "");
      const file = join(dir, "app.asar");
      await asar.createPackage(join(dir, "src"), file);
      const clean = await verifyAsarHeaderIntegrity(file);
      assert.deepEqual([clean.valid, clean.verifiedFileCount], [true, 2]);

      const bytes = await readFile(file);
      bytes.write("2222", bytes.indexOf("1111"));
      await writeFile(file, bytes);
      const changed = await verifyAsarHeaderIntegrity(file);
      assert.equal(changed.valid, false);
      assert.match(changed.violations[0], /'a\.js' content does not match/);
      assert.equal((await auditApplication(file)).overallVerdict, "BLOCK");
    }));

  it("extracts what @electron/asar extracts, including links and executables", () =>
    inTemp(async (dir) => {
      const src = join(dir, "src");
      await mkdir(join(src, "a", "b"), { recursive: true });
      await writeFile(join(src, "top.js"), "1");
      await writeFile(join(src, "a", "run.sh"), "#!/bin/sh\n", { mode: 0o755 });
      await symlink("../../top.js", join(src, "a", "b", "link.js"));
      await asar.createPackage(src, join(dir, "app.asar"));
      const out = join(dir, "out");
      const result = await extractAsarArchive(join(dir, "app.asar"), out);
      assert.equal(result.unpackedCleanly, true);
      assert.deepEqual(result.symlinks, [{ path: "a/b/link.js", target: "../../top.js" }]);
      assert.equal(await readFile(join(out, "a", "b", "link.js"), "utf-8"), "1");
      assert.ok((await stat(join(out, "a", "run.sh"))).mode & 0o100);

      // A link is not part of the Merkle root, so it is compared on its own.
      await rm(join(out, "a", "b", "link.js"));
      await symlink("../run.sh", join(out, "a", "b", "link.js"));
      const check = await verifyManifest(out, result.manifest, result.merkleRoot, result.symlinks);
      assert.deepEqual([check.valid, check.changedSymlinks], [false, ["a/b/link.js"]]);
    }));

  it("refuses links that leave the archive and leaves nothing behind", () =>
    inTemp(async (dir) => {
      const file = join(dir, "x.asar");
      // Targets are relative to the archive root, however deep the link is.
      await writeFile(file, archive({ files: { a: { files: { b: { files: { l: { link: "../secret" } } } } } } }));
      assert.equal((await verifyAsarHeaderIntegrity(file)).valid, false);

      // Harmless one by one, but the second goes through the first and out.
      await writeFile(file, archive({ files: { d: { files: { e: { files: {} } } }, x: { link: "d" }, y: { link: "x/../.." } } }));
      await assert.rejects(extractAsarArchive(file, join(dir, "out")));
      assert.deepEqual(await readdir(dir), ["x.asar"]);
    }));

  it("does not write into a folder that is in use", () =>
    inTemp(async (dir) => {
      const file = join(dir, "x.asar");
      await writeFile(file, archive({ files: { "a.js": { size: 1, offset: "0" } } }, "1"));
      await mkdir(join(dir, "out"));
      await writeFile(join(dir, "out", "mine.txt"), "keep");
      await assert.rejects(extractAsarArchive(file, join(dir, "out")), /not empty/);
      assert.deepEqual(await readdir(join(dir, "out")), ["mine.txt"]);
    }));

  it("does not take a file named lib\\a.js for lib/a.js", { skip: process.platform === "win32" }, () =>
    inTemp(async (dir) => {
      const root = join(dir, "r");
      await mkdir(join(root, "lib"), { recursive: true });
      await writeFile(join(root, "lib", "a.js"), "good");
      const file = join(dir, "x.asar");
      await writeFile(file, archive({ files: { lib: { files: { "a.js": { size: 4, offset: "0" } } } } }, "good"));
      const { manifest } = await extractAsarArchive(file, join(dir, "ref"));
      await writeFile(join(root, "lib", "a.js"), "evil");
      await writeFile(join(root, "lib\\a.js"), "good");
      const check = await verifyManifest(root, manifest);
      assert.deepEqual(check.modifiedFiles, ["lib/a.js"]);
      assert.deepEqual(check.extraFiles, ["lib\\a.js"]);
    }));
});

describe("Source scan", () => {
  it("finds settings as minifiers write them and keeps snippets short", () =>
    inTemp(async (dir) => {
      const filler = "a();".repeat(50_000);
      await writeFile(
        join(dir, "main.js"),
        `${filler}x({nodeIntegration:!0,"contextIsolation":!1,'webSecurity' : !1,sandbox:!1});${filler}`
      );
      const scan = await analyzeUnpackedAst(dir);
      assert.deepEqual(scan.alerts.map((a) => a.ruleId), ["CF-ELEC-001", "CF-ELEC-002", "CF-ELEC-003", "CF-ELEC-004"]);
      assert.ok(scan.alerts.every((a) => a.snippet.length < 200 && a.column > 200_000));
      assert.match(scan.alerts[0].snippet, /nodeIntegration:!0/);
    }));

  it("does not let the audited code switch rules off, and reads hidden folders", () =>
    inTemp(async (dir) => {
      await mkdir(join(dir, ".cache"));
      await mkdir(join(dir, "node_modules"));
      await writeFile(join(dir, ".cache", "x.jsx"), "eval(payload); // ceasefire:ignore\n");
      await writeFile(join(dir, "node_modules", "y.js"), "eval(payload);\n");
      const scan = await analyzeUnpackedAst(dir, { relativePaths: true });
      assert.deepEqual(scan.alerts.map((a) => a.file), [".cache/x.jsx"]);
      assert.deepEqual(scan.skippedDirectories, ["node_modules"]);
      assert.equal((await analyzeUnpackedAst(dir, { includeDependencies: true })).totalAlerts, 2);
    }));

  it("stays fast on hostile input", () =>
    inTemp(async (dir) => {
      await writeFile(
        join(dir, "a.js"),
        ["contextBridge.exposeInMainWorld(", "Object.prototype[", "new ", "__proto__ "].map((s) => s.repeat(30_000)).join("\n")
      );
      const start = performance.now();
      await analyzeUnpackedAst(dir);
      assert.ok(performance.now() - start < 5_000);
    }));
});

describe("Audit reports", () => {
  it("gives identical reports for an archive and removes the extracted copy", () =>
    inTemp(async (dir) => {
      const file = join(dir, "app.asar");
      await writeFile(file, archive({ files: { "a.js": { size: 5, offset: "0" } } }, "ok();"));
      const before = new Set((await readdir(tmpdir())).filter((n) => n.startsWith("ceasefire-asar-extract-")));
      const options = { deterministicTimestamp: "1970-01-01T00:00:00.000Z", hmacSecret: "k" };
      const first = JSON.stringify(await auditApplication(file, options));
      assert.equal(JSON.stringify(await auditApplication(file, options)), first);
      const left = (await readdir(tmpdir())).filter((n) => n.startsWith("ceasefire-asar-extract-") && !before.has(n));
      assert.deepEqual(left, []);

      const report = JSON.parse(first);
      assert.equal(verifyAttestation(report, "k"), true);
      assert.equal(verifyAttestation(report, "other"), false);
      assert.equal(verifyAttestation({ ...report, overallVerdict: "BLOCK" }, "k"), false);
      assert.ok(report.warnings.some((w) => w.startsWith("Fuses were not checked")));
    }));

  it("checks the archive header against Info.plist", () =>
    inTemp(async (dir) => {
      const resources = join(dir, "X.app", "Contents", "Resources");
      const framework = join(dir, "X.app", "Contents", "Frameworks", "Electron Framework.framework");
      await mkdir(resources, { recursive: true });
      await mkdir(framework, { recursive: true });
      await writeFile(join(framework, "Electron Framework"), buildFuseWirePayload());
      const file = join(resources, "app.asar");
      await writeFile(file, archive({ files: { "a.js": { size: 5, offset: "0" } } }, "ok();"));
      const { headerDigest } = await verifyAsarHeaderIntegrity(file);
      const plist = (hash) =>
        writeFile(
          join(dir, "X.app", "Contents", "Info.plist"),
          `<plist><dict><key>ElectronAsarIntegrity</key><dict><key>Resources/app.asar</key><dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>${hash}</string></dict></dict></dict></plist>`
        );
      await plist(headerDigest);
      assert.equal((await auditApplication(join(dir, "X.app"))).overallVerdict, "PASS");
      assert.equal((await auditApplication(file)).fuseReport.fusesFound, true);
      await plist("0".repeat(64));
      assert.match((await auditApplication(join(dir, "X.app"))).blockingReasons.join(), /Info\.plist/);
    }));

  it("does not pass a target in which nothing was scanned", () =>
    inTemp(async (dir) => {
      assert.equal((await auditApplication(dir)).overallVerdict, "WARN");
      assert.equal((await auditApplication(dir, { strict: true })).overallVerdict, "BLOCK");
    }));

  it("writes SARIF with encoded addresses and a result for every blocked audit", () =>
    inTemp(async (dir) => {
      await writeFile(join(dir, "a b#1%.js"), "x = { nodeIntegration: true };\n");
      const sarif = toSarifReport(await auditApplication(dir, { relativePaths: true }));
      assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "a%20b%231%25.js");
      assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startColumn, 7);

      const empty = join(dir, "empty");
      await mkdir(empty);
      const blocked = toSarifReport(await auditApplication(empty, { strict: true }));
      assert.ok(blocked.runs[0].results.length > 0);
    }));
});
