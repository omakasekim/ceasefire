import { createHmac, timingSafeEqual } from "node:crypto";
import { readFile, rm, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  extractAsarArchive,
  verifyAsarHeaderIntegrity,
  type AsarExtractionResult,
  type AsarHeaderIntegrityReport,
} from "./asar.js";
import { inspectElectronFuses, type FuseInspectionReport } from "./fuses.js";
import { analyzeUnpackedAst, type AstAnalysisSummary } from "./rea-bridge.js";

export interface DefenseAttestationReport {
  timestamp: string;
  targetPath: string;
  isAsarArchive: boolean;
  headerIntegrity?: AsarHeaderIntegrityReport;
  /** The extracted copy is deleted after the scan, so the report names no folder. */
  extraction?: Omit<AsarExtractionResult, "destinationDir">;
  fuseReport?: FuseInspectionReport;
  astAnalysis: AstAnalysisSummary;
  overallVerdict: "PASS" | "WARN" | "BLOCK";
  blockingReasons: string[];
  warnings: string[];
  attestationSignature?: string;
}

export interface AuditOptions {
  binaryPath?: string;
  strict?: boolean;
  deterministicTimestamp?: string;
  relativePaths?: boolean;
  hmacSecret?: string;
  includeDependencies?: boolean;
  honorIgnoreComments?: boolean;
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => stableJson(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const k of keys) {
    if (obj[k] !== undefined) {
      pairs.push(`${JSON.stringify(k)}:${stableJson(obj[k])}`);
    }
  }
  return "{" + pairs.join(",") + "}";
}

function attachSignatureIfRequested(
  report: DefenseAttestationReport,
  hmacSecret?: string
): DefenseAttestationReport {
  if (!hmacSecret) return report;
  const payload = stableJson(report);
  const ts = Date.parse(report.timestamp);
  const tsMs = Number.isFinite(ts) ? ts : 0;
  const digest = createHmac("sha256", hmacSecret).update(`${tsMs}.${payload}`).digest("hex");
  return {
    ...report,
    attestationSignature: `t=${tsMs},v1=${digest}`,
  };
}

/**
 * Checks the signature of a report, also after it was written to JSON and read back.
 * The time in a report is part of what is signed; it is not checked against the clock.
 */
export function verifyAttestation(report: DefenseAttestationReport, hmacSecret: string): boolean {
  if (!hmacSecret || !report || typeof report !== "object") return false;
  const { attestationSignature, ...unsigned } = report;
  if (typeof attestationSignature !== "string") return false;
  const expected = attachSignatureIfRequested(unsigned, hmacSecret).attestationSignature ?? "";
  const a = Buffer.from(expected);
  const b = Buffer.from(attestationSignature);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** The macOS bundle that an app.asar belongs to, if it is in one. */
function bundleOf(asarPath: string): string | undefined {
  return /^(.*\.app)\/Contents\/Resources\/app\.asar$/i.exec(resolve(asarPath))?.[1];
}

/** The header hash that Info.plist expects, which is what Electron itself enforces. */
async function expectedHeaderDigest(bundle: string): Promise<string | undefined> {
  const plist = await readFile(join(bundle, "Contents", "Info.plist"), "utf-8").catch(() => "");
  const at = plist.indexOf("<key>ElectronAsarIntegrity</key>");
  if (at === -1) return undefined;
  const entry = plist.indexOf("<key>Resources/app.asar</key>", at);
  if (entry === -1) return undefined;
  return /<key>hash<\/key>\s*<string>([0-9a-f]{64})<\/string>/i.exec(plist.slice(entry, entry + 1000))?.[1].toLowerCase();
}

/**
 * Audits an application bundle, an ASAR archive, or a folder of sources. The fuses are
 * read from `binaryPath`, or from the bundle that the archive is in.
 */
export async function auditApplication(
  targetPath: string,
  options: AuditOptions = {}
): Promise<DefenseAttestationReport> {
  const blockingReasons: string[] = [];
  const warnings: string[] = [];
  const timestamp = options.deterministicTimestamp ?? new Date().toISOString();

  let source = targetPath;
  let binaryPath = options.binaryPath;
  if (/\.app\/*$/i.test(targetPath)) {
    source = join(targetPath, "Contents", "Resources", "app.asar");
    binaryPath ??= targetPath;
  }
  const isAsar = (await stat(source)).isFile();
  const bundle = isAsar ? bundleOf(source) : undefined;
  binaryPath ??= bundle;

  let headerIntegrity: AsarHeaderIntegrityReport | undefined;
  let extraction: DefenseAttestationReport["extraction"];
  let fuseReport: FuseInspectionReport | undefined;
  let astAnalysis: AstAnalysisSummary | undefined;

  if (binaryPath) {
    fuseReport = await inspectElectronFuses(binaryPath);
    if (!fuseReport.allSecurityCriticalPassing) blockingReasons.push(...fuseReport.violations);
  } else if (isAsar) {
    warnings.push("Fuses were not checked: no binary was given and the archive is not in an application bundle");
  }

  const scanOptions = {
    includeDependencies: options.includeDependencies,
    honorIgnoreComments: options.honorIgnoreComments,
  };
  if (isAsar) {
    headerIntegrity = await verifyAsarHeaderIntegrity(source);
    blockingReasons.push(...headerIntegrity.violations);
    if (headerIntegrity.unhashedFileCount > 0) {
      warnings.push(`${headerIntegrity.unhashedFileCount} packed files have no hash in the archive header`);
    }
    const expected = bundle ? await expectedHeaderDigest(bundle) : undefined;
    if (expected && headerIntegrity.headerDigest && expected !== headerIntegrity.headerDigest) {
      blockingReasons.push("The archive header does not match the hash in Info.plist (ElectronAsarIntegrity)");
    }

    if (headerIntegrity.valid) {
      let scratch: string | undefined;
      try {
        const { destinationDir, ...result } = await extractAsarArchive(source);
        scratch = destinationDir;
        extraction = result;
        blockingReasons.push(...result.errors);
        if (result.warnings.length > 0) {
          warnings.push(
            `${result.warnings.length} files next to the archive differ from its header; code signing after packing does that, and so does tampering`
          );
        }
        astAnalysis = await analyzeUnpackedAst(destinationDir, { ...scanOptions, relativePaths: true });
      } catch (err) {
        blockingReasons.push(`Failed to extract ASAR archive: ${(err as Error).message}`);
      } finally {
        if (scratch) await rm(scratch, { recursive: true, force: true });
      }
    }
  } else {
    astAnalysis = await analyzeUnpackedAst(source, {
      ...scanOptions,
      relativePaths: options.relativePaths ?? false,
    });
  }

  if (astAnalysis) {
    if (astAnalysis.scannedFiles === 0) {
      warnings.push("No JavaScript, TypeScript or HTML file was found, so the score says nothing");
    }
    if (astAnalysis.skippedDirectories && astAnalysis.skippedDirectories.length > 0) {
      warnings.push(`Not scanned: ${astAnalysis.skippedDirectories.length} dependency or .git folders`);
    }
    for (const alert of astAnalysis.alerts) {
      if (alert.severity === "CRITICAL" || (options.strict && alert.severity === "HIGH")) {
        blockingReasons.push(`[${alert.category}] ${alert.description} in ${alert.file}:${alert.line}`);
      }
    }
    if (options.strict && astAnalysis.securityScore < 85) {
      blockingReasons.push(`Strict mode threshold failed: security score ${astAnalysis.securityScore} < 85`);
    }
    if (options.strict && astAnalysis.scannedFiles === 0) blockingReasons.push("Strict mode: nothing was scanned");
  }

  const analysis = astAnalysis ?? { scannedFiles: 0, totalAlerts: 0, alerts: [], securityScore: 0 };
  const overallVerdict =
    blockingReasons.length > 0
      ? "BLOCK"
      : analysis.securityScore < 85 || analysis.scannedFiles === 0
        ? "WARN"
        : "PASS";

  return attachSignatureIfRequested(
    {
      timestamp,
      targetPath,
      isAsarArchive: isAsar,
      headerIntegrity,
      extraction,
      fuseReport,
      astAnalysis: analysis,
      overallVerdict,
      blockingReasons,
      warnings,
    },
    options.hmacSecret
  );
}
