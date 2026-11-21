#!/usr/bin/env node

import { readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { CEASEFIRE_VERSION, verifyLedger,                       } from "@ceasefire/core";
import {
  auditApplication,
  extractAsarArchive,
  toSarifReport,
  verifyAsarHeaderIntegrity,
  verifyManifest,
                          
} from "@ceasefire/defender";
import { detectChallenge, fingerprintRequest } from "@ceasefire/waf";
import { renderAttackDefenseMatrix,                         } from "./visualizer.js";
import { runBenchmarks } from "./bench.js";

function getFlagValue(args          , flag        )                     {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  const next = args[idx + 1];
  if (!next || next.startsWith("--")) return undefined;
  return next;
}

function hasFlag(args          , flag        )          {
  return args.includes(flag);
}

async function readFileOrInline(value        )                  {
  if (existsSync(value)) {
    return readFile(value, "utf-8");
  }
  return value;
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h") {
    printHelp();
    process.exit(0);
  }

  if (command === "--version" || command === "-v" || command === "version") {
    console.log(`ceasefire ${CEASEFIRE_VERSION}`);
    process.exit(0);
  }

  if (command === "extract") {
    const input = getFlagValue(args, "--input");
    const target = getFlagValue(args, "--target");
    const manifestOut = getFlagValue(args, "--manifest");
    const jsonMode = hasFlag(args, "--json");

    if (!input) {
      console.error("Error: --input <path-to-asar> is required");
      process.exit(1);
    }

    if (!jsonMode) {
      console.log(`Extracting ASAR archive: ${input}...`);
    }
    try {
      const res = await extractAsarArchive(input, target);
      if (manifestOut) {
        await writeFile(
          manifestOut,
          JSON.stringify(
            {
              archiveDigest: res.archiveDigest,
              merkleRoot: res.merkleRoot,
              totalFiles: res.totalFiles,
              totalBytes: res.totalBytes,
              manifest: res.manifest,
            },
            null,
            2
          ) + "\n",
          "utf-8"
        );
      }

      if (jsonMode) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(`Successfully unpacked ${res.totalFiles} files (${res.totalBytes} bytes) to ${res.destinationDir}`);
        console.log(`SHA-256 Digest: ${res.archiveDigest}`);
        console.log(`Merkle Root:    ${res.merkleRoot}`);
        if (manifestOut) {
          console.log(`Manifest saved: ${manifestOut}`);
        }
      }
      process.exit(res.unpackedCleanly ? 0 : 2);
    } catch (err) {
      console.error(`Extraction failed: ${(err         ).message}`);
      process.exit(1);
    }
  }

  if (command === "audit") {
    const input = getFlagValue(args, "--input");
    const binary = getFlagValue(args, "--binary");
    const output = getFlagValue(args, "--output");
    const strict = hasFlag(args, "--strict");
    const jsonMode = hasFlag(args, "--json");
    const sarifMode = hasFlag(args, "--sarif");
    const deterministic = hasFlag(args, "--deterministic");
    const hmacSecret = getFlagValue(args, "--hmac-secret") ?? process.env.CEASEFIRE_HMAC_SECRET;

    if (!input) {
      console.error("Error: --input <path> is required");
      process.exit(1);
    }

    if (!jsonMode && !sarifMode && !output) {
      console.log(`Auditing target: ${input}...`);
    }

    const report = await auditApplication(input, {
      binaryPath: binary,
      strict,
      deterministicTimestamp: deterministic ? "1970-01-01T00:00:00.000Z" : undefined,
      relativePaths: deterministic || sarifMode,
      hmacSecret,
    });

    const formatted = sarifMode
      ? JSON.stringify(toSarifReport(report, CEASEFIRE_VERSION), null, 2)
      : JSON.stringify(report, null, 2);

    if (output) {
      await writeFile(output, formatted + "\n", "utf-8");
      if (jsonMode || sarifMode) {
        console.log(formatted);
      } else {
        console.log(`Audit verdict: ${report.overallVerdict} (score: ${report.astAnalysis.securityScore}/100)`);
        console.log(`Report written: ${output}`);
      }
    } else {
      console.log(formatted);
    }

    if (report.overallVerdict === "BLOCK") {
      process.exit(2);
    }
    process.exit(0);
  }

  if (command === "verify") {
    const asarPath = getFlagValue(args, "--asar");
    const inputDir = getFlagValue(args, "--input");
    const manifestPath = getFlagValue(args, "--manifest");
    const ledgerPath = getFlagValue(args, "--ledger");
    const hmacSecret = getFlagValue(args, "--hmac-secret") ?? process.env.CEASEFIRE_HMAC_SECRET;
    const jsonMode = hasFlag(args, "--json");

    if (asarPath) {
      const report = await verifyAsarHeaderIntegrity(asarPath);
      if (jsonMode) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(
          `ASAR Header Verification: ${report.valid ? "PASS" : "FAIL"} (${report.fileCount} files, digest ${report.archiveDigest.slice(0, 16)}...)`
        );
        for (const v of report.violations) {
          console.error(`  - ${v}`);
        }
      }
      process.exit(report.valid ? 0 : 2);
    }

    if (inputDir && manifestPath) {
      const raw = await readFile(manifestPath, "utf-8");
      const parsed = JSON.parse(raw)     
                                        
                            
       ;
      const expectedManifest = Array.isArray(parsed)
        ? (parsed                        )
        : parsed.manifest ?? [];
      const res = await verifyManifest(inputDir, expectedManifest, parsed.merkleRoot);
      if (jsonMode) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Manifest Verification: ${res.valid ? "PASS" : "FAIL"} (${res.checkedFiles} files, merkle ${res.computedMerkleRoot.slice(0, 16)}...)`
        );
        if (res.missingFiles.length > 0) console.error(`  Missing:  ${res.missingFiles.join(", ")}`);
        if (res.extraFiles.length > 0) console.error(`  Extra:    ${res.extraFiles.join(", ")}`);
        if (res.modifiedFiles.length > 0) console.error(`  Modified: ${res.modifiedFiles.join(", ")}`);
        for (const err of res.errors) console.error(`  Error:    ${err}`);
      }
      process.exit(res.valid ? 0 : 2);
    }

    if (ledgerPath) {
      const raw = await readFile(ledgerPath, "utf-8");
      const parsed = JSON.parse(raw)                                                         ;
      const entries = Array.isArray(parsed) ? parsed : parsed.entries ?? [];
      const res = verifyLedger(entries, hmacSecret);
      if (jsonMode) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Audit Ledger Verification: ${res.valid ? "PASS" : "FAIL"} (${res.checkedEntries} entries, head ${res.headHash.slice(0, 16)}...)`
        );
        for (const err of res.errors) console.error(`  - ${err}`);
      }
      process.exit(res.valid ? 0 : 2);
    }

    console.error(
      "Error: verify requires --asar <archive.asar>, --input <dir> --manifest <manifest.json>, or --ledger <ledger.json>"
    );
    process.exit(1);
  }

  if (command === "inspect-waf") {
    const headersArg = getFlagValue(args, "--headers");
    const statusRaw = getFlagValue(args, "--status") ?? "200";
    const bodyArg = getFlagValue(args, "--body");
    const method = getFlagValue(args, "--method") ?? "GET";
    const reqPath = getFlagValue(args, "--path") ?? "/";
    const jsonMode = hasFlag(args, "--json");

    if (!headersArg) {
      console.error("Error: --headers <headers.json|json-string> is required");
      process.exit(1);
    }

    const statusCode = parseInt(statusRaw, 10);
    if (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) {
      console.error(`Error: invalid HTTP status code '${statusRaw}'`);
      process.exit(1);
    }

    const headersRaw = await readFileOrInline(headersArg);
    const headers = JSON.parse(headersRaw)                                      ;
    const bodyText = bodyArg ? await readFileOrInline(bodyArg) : undefined;

    const telemetry = detectChallenge(statusCode, headers, bodyText);
    const fingerprint = fingerprintRequest({ method, path: reqPath, headers });
    const result = { statusCode, telemetry, fingerprint };

    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`WAF Vendor:    ${telemetry.vendor}`);
      console.log(`Blocked:       ${telemetry.isBlocked}`);
      console.log(`Interstitial:  ${telemetry.isChallengeInterstitial}`);
      console.log(`Confidence:    ${telemetry.confidence ?? 0}/100`);
      console.log(`FNV-1a64:      ${fingerprint.fnv64}`);
      if (telemetry.fingerprintEvidence.length > 0) {
        console.log(`Evidence:      ${telemetry.fingerprintEvidence.join("; ")}`);
      }
    }
    process.exit(0);
  }

  if (command === "bench") {
    const iterRaw = getFlagValue(args, "--iterations") ?? "2000";
    const iterations = parseInt(iterRaw, 10);
    const jsonMode = hasFlag(args, "--json");

    if (!Number.isInteger(iterations) || iterations < 10) {
      console.error(`Error: --iterations must be an integer >= 10 (got '${iterRaw}')`);
      process.exit(1);
    }

    const report = runBenchmarks(iterations);
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Ceasefire v${report.version} Benchmark (${report.iterations} iterations, Node ${report.nodeVersion})`);
      for (const b of report.benchmarks) {
        console.log(
          `  ${b.name.padEnd(32)} ${String(b.opsPerSec).padStart(10)} ops/s  (${b.usPerOp} us/op)`
        );
      }
    }
    process.exit(0);
  }

  if (command === "visualize") {
    const jsonMode = hasFlag(args, "--json");
    const events                       = [
      {
        phase: "Initial Ingestion",
        offenseVector: "Trojanized app.asar payload",
        defenseMechanism: "Atomic Sandboxed Unpacker",
        status: "QUARANTINED",
        details: "Path-confinement asserted; temp scratch isolated",
      },
      {
        phase: "Archive Traversals",
        offenseVector: "Directory slip (../evil.js)",
        defenseMechanism: "assertPathConfinement Guard",
        status: "BLOCKED",
        details: "Refused escape from scratch boundary",
      },
      {
        phase: "Runtime Execution",
        offenseVector: "ELECTRON_RUN_AS_NODE bypass",
        defenseMechanism: "Binary Electron Fuse Check",
        status: "BLOCKED",
        details: "onlyLoadAppFromAsar missing or disabled",
      },
      {
        phase: "AST Injection Sink",
        offenseVector: "nodeIntegration: true injection",
        defenseMechanism: "REA Static Application Graph",
        status: "INTERCEPTED",
        details: "Disallowed renderer root privileges",
      },
      {
        phase: "Edge WAF Evasion",
        offenseVector: "Rapid Turnstile header spoofing",
        defenseMechanism: "Deterministic DFA & Hysteresis",
        status: "MITIGATED",
        details: "Quarantined via rolling confirm ticks",
      },
    ];

    if (jsonMode) {
      console.log(JSON.stringify({ version: CEASEFIRE_VERSION, events }, null, 2));
    } else {
      console.log(renderAttackDefenseMatrix(events));
    }
    process.exit(0);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(1);
}

function printHelp() {
  console.log(`
Ceasefire v${CEASEFIRE_VERSION} (@ceasefire/cli) - Sovereign Edge Runtime & Capability Defense Architecture

Usage:
  ceasefire extract --input <archive.asar> [--target <dir>] [--manifest <file.json>] [--json]
  ceasefire audit --input <app.asar|dir> [--binary <bin>] [--strict] [--json] [--sarif] [--output <file>] [--deterministic] [--hmac-secret <secret>]
  ceasefire verify --asar <archive.asar> [--json]
  ceasefire verify --input <dir> --manifest <manifest.json> [--json]
  ceasefire verify --ledger <ledger.json> [--hmac-secret <secret>] [--json]
  ceasefire inspect-waf --headers <file.json|json> [--status <code>] [--body <file|text>] [--json]
  ceasefire bench [--iterations <n>] [--json]
  ceasefire visualize [--json]
  ceasefire --version
  ceasefire --help
`);
}

main().catch((err) => {
  console.error(`Ceasefire CLI Error: ${err.message}`);
  process.exit(1);
});
