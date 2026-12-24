#!/usr/bin/env node

import { readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { CEASEFIRE_VERSION, verifyLedger,                       } from "@ceasefire/core";
import {
  auditApplication,
  extractAsarArchive,
  toSarifReport,
  verifyAsarHeaderIntegrity,
  verifyAttestation,
  verifyManifest,
                          
                                
                    
} from "@ceasefire/defender";
import { detectChallenge, fingerprintRequest } from "@ceasefire/waf";
import { renderAttackDefenseMatrix } from "./visualizer.js";
import { runAttackSimulation } from "./simulation.js";
import { runBenchmarks } from "./bench.js";

const VALUE_FLAGS                           = {
  extract: ["--input", "--target", "--manifest"],
  audit: ["--input", "--binary", "--output", "--hmac-secret"],
  verify: ["--asar", "--input", "--manifest", "--ledger", "--head", "--report", "--hmac-secret"],
  "inspect-waf": ["--headers", "--status", "--body", "--method", "--path"],
  bench: ["--iterations"],
  visualize: [],
};
const SWITCH_FLAGS                           = {
  extract: ["--json"],
  audit: ["--strict", "--json", "--sarif", "--deterministic", "--include-dependencies", "--honor-ignore"],
  verify: ["--json"],
  "inspect-waf": ["--json"],
  bench: ["--json"],
  visualize: ["--json"],
};

/**
 * Rejects anything unknown or incomplete. In a security gate a mistyped `--strict` or an
 * `--hmac-secret` without its value must not turn into a weaker check.
 */
function findUsageError(command        , args          )                     {
  const seen = new Set        ();
  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    const takesValue = VALUE_FLAGS[command].includes(arg);
    if (!takesValue && !SWITCH_FLAGS[command].includes(arg)) return `unexpected argument '${arg}' for ${command}`;
    if (seen.has(arg)) return `${arg} was given twice`;
    seen.add(arg);
    if (takesValue) {
      const value = args[++i];
      if (!value || value.startsWith("--")) return `${arg} needs a value`;
    }
  }
  return undefined;
}

function getFlagValue(args          , flag        )                     {
  const idx = args.indexOf(flag);
  return idx === -1 ? undefined : args[idx + 1];
}

function hasFlag(args          , flag        )          {
  return args.includes(flag);
}

/** Names from an archive must not be able to drive the terminal. */
function plain(text        )         {
  return text.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "?");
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

  if (!Object.hasOwn(VALUE_FLAGS, command)) {
    console.error(`Unknown command: ${plain(command)}`);
    printHelp();
    process.exit(1);
  }
  const usageError = findUsageError(command, args);
  if (usageError) {
    console.error(`Error: ${plain(usageError)}`);
    process.exit(1);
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
              symlinks: res.symlinks,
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
        for (const e of res.errors) console.error(`  - ${plain(e)}`);
      }
      process.exit(res.unpackedCleanly ? 0 : 2);
    } catch (err) {
      console.error(`Extraction failed: ${plain((err         ).message)}`);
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
      includeDependencies: hasFlag(args, "--include-dependencies"),
      honorIgnoreComments: hasFlag(args, "--honor-ignore"),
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
        for (const reason of report.blockingReasons) console.log(`  - ${plain(reason)}`);
        for (const warning of report.warnings) console.log(`  Note: ${plain(warning)}`);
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
    const headHash = getFlagValue(args, "--head");
    const reportPath = getFlagValue(args, "--report");
    const jsonMode = hasFlag(args, "--json");

    // Exactly one thing is verified; a second one would silently be left out.
    const modes = [asarPath, inputDir, ledgerPath, reportPath].filter((m) => m !== undefined).length;
    if (modes > 1 || (inputDir === undefined) !== (manifestPath === undefined) || (headHash && !ledgerPath)) {
      console.error(
        "Error: use one of --asar, --input with --manifest, --ledger (with --head), or --report"
      );
      process.exit(1);
    }

    if (reportPath) {
      if (!hmacSecret) {
        console.error("Error: verify --report needs --hmac-secret or CEASEFIRE_HMAC_SECRET");
        process.exit(1);
      }
      const report = JSON.parse(await readFile(reportPath, "utf-8"))                            ;
      const valid = verifyAttestation(report, hmacSecret);
      console.log(
        jsonMode
          ? JSON.stringify({ valid, verdict: valid ? report.overallVerdict : undefined }, null, 2)
          : `Report Signature: ${valid ? `PASS (audit verdict ${report.overallVerdict})` : "FAIL"}`
      );
      process.exit(valid ? 0 : 2);
    }

    if (asarPath) {
      const report = await verifyAsarHeaderIntegrity(asarPath);
      if (jsonMode) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(
          `ASAR Header Verification: ${report.valid ? "PASS" : "FAIL"} (${report.fileCount} files, ${report.verifiedFileCount} with verified hashes, digest ${report.archiveDigest.slice(0, 16)}...)`
        );
        for (const v of report.violations) {
          console.error(`  - ${plain(v)}`);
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
        : parsed?.manifest;
      if (
        !Array.isArray(expectedManifest) ||
        !expectedManifest.every((m) => m && typeof m.path === "string" && typeof m.sha256 === "string")
      ) {
        console.error(`Error: '${manifestPath}' is not a Ceasefire manifest`);
        process.exit(1);
      }
      const res = await verifyManifest(inputDir, expectedManifest, parsed.merkleRoot, parsed.symlinks);
      if (jsonMode) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Manifest Verification: ${res.valid ? "PASS" : "FAIL"} (${res.checkedFiles} files, merkle ${res.computedMerkleRoot.slice(0, 16)}...)`
        );
        if (res.missingFiles.length > 0) console.error(`  Missing:  ${plain(res.missingFiles.join(", "))}`);
        if (res.extraFiles.length > 0) console.error(`  Extra:    ${plain(res.extraFiles.join(", "))}`);
        if (res.modifiedFiles.length > 0) console.error(`  Modified: ${plain(res.modifiedFiles.join(", "))}`);
        if (res.changedSymlinks.length > 0) console.error(`  Symlinks: ${plain(res.changedSymlinks.join(", "))}`);
        for (const err of res.errors) console.error(`  Error:    ${plain(err)}`);
      }
      process.exit(res.valid ? 0 : 2);
    }

    if (ledgerPath) {
      const raw = await readFile(ledgerPath, "utf-8");
      const parsed = JSON.parse(raw)    
                            
                                                             ;
      const entries = Array.isArray(parsed) ? parsed : parsed?.entries;
      if (!Array.isArray(entries)) {
        console.error(`Error: '${ledgerPath}' is not a Ceasefire ledger`);
        process.exit(1);
      }
      const recordedHead = Array.isArray(parsed) ? undefined : parsed.headHash;
      const res = verifyLedger(entries, hmacSecret, headHash?.toLowerCase() ?? recordedHead);
      if (jsonMode) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Audit Ledger Verification: ${res.valid ? "PASS" : "FAIL"} (${res.checkedEntries} entries, head ${res.headHash.slice(0, 16)}...)`
        );
        for (const err of res.errors) console.error(`  - ${plain(err)}`);
      }
      process.exit(res.valid ? 0 : 2);
    }

    console.error(
      "Error: verify requires --asar <archive.asar>, --input <dir> --manifest <manifest.json>, --ledger <ledger.json>, or --report <report.json>"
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

    const statusCode = Number(statusRaw);
    if (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) {
      console.error(`Error: invalid HTTP status code '${statusRaw}'`);
      process.exit(1);
    }

    const headersRaw = await readFileOrInline(headersArg);
    const parsedHeaders          = JSON.parse(headersRaw);
    if (!parsedHeaders || typeof parsedHeaders !== "object" || Array.isArray(parsedHeaders)) {
      console.error("Error: --headers must be a JSON object");
      process.exit(1);
    }
    // Repeated headers come as lists, numbers unquoted; both mean their text.
    const headers = Object.fromEntries(Object.entries(parsedHeaders).map(([k, v]) => [k, String(v)]));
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
    const iterations = Number(iterRaw);
    const jsonMode = hasFlag(args, "--json");

    if (!Number.isInteger(iterations) || iterations < 10 || iterations > 10_000_000) {
      console.error(`Error: --iterations must be an integer from 10 to 10000000 (got '${iterRaw}')`);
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
    const events = await runAttackSimulation();

    if (jsonMode) {
      console.log(JSON.stringify({ version: CEASEFIRE_VERSION, events }, null, 2));
    } else {
      console.log(renderAttackDefenseMatrix(events));
    }
    process.exit(events.some((e) => e.status === "BREACHED") ? 2 : 0);
  }
}

function printHelp() {
  console.log(`
Ceasefire v${CEASEFIRE_VERSION} (@ceasefire/cli) - Sovereign Edge Runtime & Capability Defense Architecture

Usage:
  ceasefire extract --input <archive.asar> [--target <dir>] [--manifest <file.json>] [--json]
  ceasefire audit --input <App.app|app.asar|dir> [--binary <bin>] [--strict] [--json] [--sarif]
                  [--output <file>] [--deterministic] [--include-dependencies] [--honor-ignore]
                  [--hmac-secret <secret>]
  ceasefire verify --asar <archive.asar> [--json]
  ceasefire verify --input <dir> --manifest <manifest.json> [--json]
  ceasefire verify --ledger <ledger.json> [--head <hash>] [--hmac-secret <secret>] [--json]
  ceasefire verify --report <report.json> --hmac-secret <secret> [--json]
  ceasefire inspect-waf --headers <file.json|json> [--status <code>] [--body <file|text>]
                        [--method <verb>] [--path <path>] [--json]
  ceasefire bench [--iterations <n>] [--json]
  ceasefire visualize [--json]
  ceasefire --version
  ceasefire --help

Exit codes: 0 passed, 1 wrong usage or unreadable input, 2 blocked or failed verification.
The secret can also be given as CEASEFIRE_HMAC_SECRET, which keeps it out of the process list.
`);
}

main().catch((err) => {
  console.error(`Ceasefire CLI Error: ${plain(err.message)}`);
  process.exit(1);
});
