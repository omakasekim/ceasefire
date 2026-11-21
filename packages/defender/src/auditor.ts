import { createHmac } from "node:crypto";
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
  extraction?: AsarExtractionResult;
  fuseReport?: FuseInspectionReport;
  astAnalysis: AstAnalysisSummary;
  overallVerdict: "PASS" | "WARN" | "BLOCK";
  blockingReasons: string[];
  attestationSignature?: string;
}

export interface AuditOptions {
  binaryPath?: string;
  strict?: boolean;
  deterministicTimestamp?: string;
  relativePaths?: boolean;
  hmacSecret?: string;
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
 * Executes an end-to-end defensive audit against an ASAR archive or unpacked directory.
 */
export async function auditApplication(
  targetPath: string,
  options: AuditOptions = {}
): Promise<DefenseAttestationReport> {
  const isAsar = targetPath.endsWith(".asar");
  const blockingReasons: string[] = [];
  const timestamp = options.deterministicTimestamp ?? new Date().toISOString();

  let headerIntegrity: AsarHeaderIntegrityReport | undefined;
  let extraction: AsarExtractionResult | undefined;
  let scanDir = targetPath;

  if (isAsar) {
    headerIntegrity = await verifyAsarHeaderIntegrity(targetPath);
    if (!headerIntegrity.valid) {
      blockingReasons.push(...headerIntegrity.violations);
      return attachSignatureIfRequested(
        {
          timestamp,
          targetPath,
          isAsarArchive: true,
          headerIntegrity,
          astAnalysis: { scannedFiles: 0, totalAlerts: 0, alerts: [], securityScore: 0 },
          overallVerdict: "BLOCK",
          blockingReasons,
        },
        options.hmacSecret
      );
    }

    try {
      extraction = await extractAsarArchive(targetPath);
      scanDir = extraction.destinationDir;
      if (!extraction.unpackedCleanly) {
        blockingReasons.push("ASAR extraction encountered file system or traversal errors");
      }
    } catch (err) {
      blockingReasons.push(`Failed to extract ASAR archive: ${(err as Error).message}`);
      return attachSignatureIfRequested(
        {
          timestamp,
          targetPath,
          isAsarArchive: true,
          headerIntegrity,
          astAnalysis: { scannedFiles: 0, totalAlerts: 0, alerts: [], securityScore: 0 },
          overallVerdict: "BLOCK",
          blockingReasons,
        },
        options.hmacSecret
      );
    }
  }

  // Inspect Fuses if binaryPath is provided
  let fuseReport: FuseInspectionReport | undefined;
  if (options.binaryPath) {
    fuseReport = await inspectElectronFuses(options.binaryPath);
    if (!fuseReport.allSecurityCriticalPassing) {
      blockingReasons.push(...fuseReport.violations);
    }
  }

  // Run AST Analysis
  const astAnalysis = await analyzeUnpackedAst(scanDir, {
    relativePaths: options.relativePaths ?? false,
  });
  for (const alert of astAnalysis.alerts) {
    if (alert.severity === "CRITICAL" || (options.strict && alert.severity === "HIGH")) {
      blockingReasons.push(`[${alert.category}] ${alert.description} in ${alert.file}:${alert.line}`);
    }
  }

  let overallVerdict: "PASS" | "WARN" | "BLOCK" = "PASS";
  if (blockingReasons.length > 0) {
    overallVerdict = "BLOCK";
  } else if (astAnalysis.securityScore < 85) {
    overallVerdict = options.strict ? "BLOCK" : "WARN";
    if (options.strict) {
      blockingReasons.push(
        `Strict mode threshold failed: security score ${astAnalysis.securityScore} < 85`
      );
    }
  }

  return attachSignatureIfRequested(
    {
      timestamp,
      targetPath,
      isAsarArchive: isAsar,
      headerIntegrity,
      extraction,
      fuseReport,
      astAnalysis,
      overallVerdict,
      blockingReasons,
    },
    options.hmacSecret
  );
}
