import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import * as asar from "@electron/asar";

import {
  analyzeUnpackedAst,
  assertPathConfinement,
  auditApplication,
  buildFuseWirePayload,
  computeMerkleRoot,
  extractAsarArchive,
  inspectElectronFuses,
  toSarifReport,
  verifyAsarHeaderIntegrity,
  verifyManifest,
} from "../src/index.js";

function buildSyntheticAsar(headerObj, payloadBuf = Buffer.alloc(0)) {
  const jsonBuf = Buffer.from(JSON.stringify(headerObj), "utf-8");
  const alignedJsonLen = Math.ceil(jsonBuf.length / 4) * 4;
  const headerPayloadSize = 4 + alignedJsonLen;
  const headerSize = 4 + headerPayloadSize;

  const out = Buffer.alloc(8 + headerSize + payloadBuf.length, 0);
  out.writeUInt32LE(4, 0);
  out.writeUInt32LE(headerSize, 4);
  out.writeUInt32LE(headerPayloadSize, 8);
  out.writeUInt32LE(jsonBuf.length, 12);
  jsonBuf.copy(out, 16);
  payloadBuf.copy(out, 8 + headerSize);
  return out;
}

describe("@ceasefire/defender: ASAR Integrity, Merkle Manifests, Fuses, AST Rules, and SARIF", () => {
  it("hardens assertPathConfinement against backslash traversal, NUL bytes, and absolute escapes", () => {
    const root = "/tmp/ceasefire-root";
    assert.doesNotThrow(() => assertPathConfinement("app/main.js", root));
    assert.throws(() => assertPathConfinement("..\\..\\etc\\passwd", root), /Path traversal/);
    assert.throws(() => assertPathConfinement("app/ok.js\0.png", root), /Path traversal/);
    assert.throws(() => assertPathConfinement("/etc/shadow", root), /Path traversal/);
  });

  it("performs real @electron/asar pack, header verify, extract, Merkle root, and tamper detection", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-asar-roundtrip-"));
    try {
      const srcDir = join(workDir, "src");
      const extractDir = join(workDir, "unpacked");
      const asarPath = join(workDir, "app.asar");
      await mkdir(join(srcDir, "lib"), { recursive: true });
      await writeFile(join(srcDir, "index.js"), "export const ok = 42;\n");
      await writeFile(join(srcDir, "lib", "util.js"), "export const add = (a, b) => a + b;\n");

      await asar.createPackage(srcDir, asarPath);

      const headerCheck = await verifyAsarHeaderIntegrity(asarPath);
      assert.equal(headerCheck.valid, true);
      assert.equal(headerCheck.fileCount, 2);

      const extracted = await extractAsarArchive(asarPath, extractDir);
      assert.equal(extracted.unpackedCleanly, true);
      assert.equal(extracted.totalFiles, 2);
      assert.match(extracted.merkleRoot, /^[0-9a-f]{64}$/);
      assert.equal(computeMerkleRoot(extracted.manifest), extracted.merkleRoot);
      assert.deepEqual(
        extracted.manifest.map((m) => m.path),
        ["index.js", "lib/util.js"]
      );

      // Clean manifest verification
      const cleanVerify = await verifyManifest(extractDir, extracted.manifest, extracted.merkleRoot);
      assert.equal(cleanVerify.valid, true);

      // Modify a file -> detected
      await writeFile(join(extractDir, "index.js"), "export const ok = 999;\n");
      const modVerify = await verifyManifest(extractDir, extracted.manifest, extracted.merkleRoot);
      assert.equal(modVerify.valid, false);
      assert.deepEqual(modVerify.modifiedFiles, ["index.js"]);

      // Restore and add an extra unexpected file + escaping symlink
      await writeFile(join(extractDir, "index.js"), "export const ok = 42;\n");
      await writeFile(join(extractDir, "backdoor.js"), "console.log('pwn');\n");
      const extraVerify = await verifyManifest(extractDir, extracted.manifest, extracted.merkleRoot);
      assert.equal(extraVerify.valid, false);
      assert.deepEqual(extraVerify.extraFiles, ["backdoor.js"]);

      await rm(join(extractDir, "backdoor.js"));
      await symlink("/etc/hosts", join(extractDir, "escape.link"));
      const linkVerify = await verifyManifest(extractDir, extracted.manifest, extracted.merkleRoot);
      assert.equal(linkVerify.valid, false);
      assert.ok(linkVerify.errors.some((e) => e.includes("Symlink escape")));
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("blocks hostile ASAR headers (traversal names, escaping symlinks, out-of-bounds offsets) pre-extraction", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-hostile-asar-"));
    try {
      const traversalAsar = join(workDir, "traversal.asar");
      await writeFile(
        traversalAsar,
        buildSyntheticAsar({ files: { "..": { files: { "evil.js": { size: 4, offset: "0" } } } } }, Buffer.from("evil"))
      );
      const r1 = await verifyAsarHeaderIntegrity(traversalAsar);
      assert.equal(r1.valid, false);
      assert.ok(r1.violations.some((v) => v.includes("Hostile ASAR entry name")));

      // auditApplication must block before extracting
      const auditRes = await auditApplication(traversalAsar);
      assert.equal(auditRes.overallVerdict, "BLOCK");
      assert.equal(auditRes.extraction, undefined);

      const symlinkAsar = join(workDir, "symlink.asar");
      await writeFile(
        symlinkAsar,
        buildSyntheticAsar({ files: { "leak.txt": { link: "../../etc/passwd" } } })
      );
      const r2 = await verifyAsarHeaderIntegrity(symlinkAsar);
      assert.equal(r2.valid, false);
      assert.ok(r2.violations.some((v) => v.includes("escapes archive root")));

      const oobAsar = join(workDir, "oob.asar");
      await writeFile(
        oobAsar,
        buildSyntheticAsar({ files: { "huge.js": { size: 99999, offset: "0" } } }, Buffer.from("tiny"))
      );
      const r3 = await verifyAsarHeaderIntegrity(oobAsar);
      assert.equal(r3.valid, false);
      assert.ok(r3.violations.some((v) => v.includes("exceeds payload bounds")));
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("verifies hardened, misconfigured, and truncated Electron fuse wires", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-fuses-"));
    try {
      const hardenedPath = join(workDir, "hardened.bin");
      await writeFile(hardenedPath, Buffer.concat([Buffer.from("ELF_HEADER"), buildFuseWirePayload()]));
      const okReport = await inspectElectronFuses(hardenedPath);
      assert.equal(okReport.fusesFound, true);
      assert.equal(okReport.allSecurityCriticalPassing, true);
      assert.equal(okReport.violations.length, 0);
      assert.equal(okReport.fuseVersion, 1);

      const weakPath = join(workDir, "weak.bin");
      await writeFile(
        weakPath,
        buildFuseWirePayload({ runAsNode: true, enableEmbeddedAsarIntegrityValidation: false })
      );
      const weakReport = await inspectElectronFuses(weakPath);
      assert.equal(weakReport.fusesFound, true);
      assert.equal(weakReport.allSecurityCriticalPassing, false);
      assert.equal(weakReport.violations.length, 2);

      const truncatedPath = join(workDir, "truncated.bin");
      await writeFile(truncatedPath, buildFuseWirePayload().subarray(0, 32 + 2 + 2));
      const truncReport = await inspectElectronFuses(truncatedPath);
      assert.equal(truncReport.fusesFound, true);
      assert.equal(truncReport.allSecurityCriticalPassing, false);
      assert.ok(truncReport.violations.some((v) => v.includes("truncated")));
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("detects expanded AST sinks, enforces strict mode, guarantees deterministic output, and emits SARIF 2.1.0", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "ceasefire-ast-sarif-"));
    try {
      await writeFile(
        join(workDir, "preload.js"),
        [
          "const opts = { webSecurity: false, sandbox: false, enableRemoteModule: true };",
          "contextBridge.exposeInMainWorld('api', { ipcRenderer });",
          "target.__proto__ = { isAdmin: true };",
          "require('child_process').execSync(userInput);",
          "eval('ignored'); // ceasefire:ignore",
        ].join("\n")
      );

      const ast = await analyzeUnpackedAst(workDir, { relativePaths: true, honorIgnoreComments: true });
      const ruleIds = new Set(ast.alerts.map((a) => a.ruleId));
      assert.ok(ruleIds.has("CF-ELEC-003"));
      assert.ok(ruleIds.has("CF-ELEC-004"));
      assert.ok(ruleIds.has("CF-ELEC-005"));
      assert.ok(ruleIds.has("CF-IPC-002"));
      assert.ok(ruleIds.has("CF-PROTO-001"));
      assert.ok(ruleIds.has("CF-RCE-002"));
      assert.equal(ruleIds.has("CF-RCE-001"), false, "inline ceasefire:ignore should suppress eval rule");

      // Deterministic reproducibility (INV-05)
      const opts = {
        strict: true,
        deterministicTimestamp: "2026-11-21T00:00:00.000Z",
        relativePaths: true,
        hmacSecret: "attest-key",
      };
      const rep1 = await auditApplication(workDir, opts);
      const rep2 = await auditApplication(workDir, opts);
      assert.equal(JSON.stringify(rep1), JSON.stringify(rep2));
      assert.equal(rep1.overallVerdict, "BLOCK");
      assert.match(rep1.attestationSignature ?? "", /^t=\d+,v1=[0-9a-f]{64}$/);

      // SARIF 2.1.0 export
      const sarif = toSarifReport(rep1, "0.2.0");
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs.length, 1);
      assert.equal(sarif.runs[0].tool.driver.version, "0.2.0");
      assert.ok(sarif.runs[0].tool.driver.rules.length >= 6);
      assert.ok(sarif.runs[0].results.length >= 6);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });
});
