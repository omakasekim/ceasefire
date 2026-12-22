import type { DefenseAttestationReport } from "./auditor.js";

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region?: { startLine: number };
    };
  }>;
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

function severityToSarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
}

/**
 * Converts a Ceasefire DefenseAttestationReport into a SARIF v2.1.0 log suitable for
 * CI code scanning upload and deterministic security gate evaluation.
 */
export function toSarifReport(
  report: DefenseAttestationReport,
  toolVersion = "0.3.0"
): SarifLog {
  const rulesById = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const alert of report.astAnalysis.alerts) {
    const ruleId = alert.ruleId ?? `CF-${alert.category}`;
    const level = severityToSarifLevel(alert.severity);

    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: alert.category,
        shortDescription: { text: alert.description },
        defaultConfiguration: { level },
      });
    }

    results.push({
      ruleId,
      level,
      message: {
        text: alert.snippet ? `${alert.description} [${alert.snippet}]` : alert.description,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: alert.file.replace(/\\/g, "/") },
            ...(alert.line !== undefined ? { region: { startLine: alert.line } } : {}),
          },
        },
      ],
    });
  }

  if (report.fuseReport && report.fuseReport.violations.length > 0) {
    const ruleId = "CF-FUSE-001";
    rulesById.set(ruleId, {
      id: ruleId,
      name: "ELECTRON_FUSE_VIOLATION",
      shortDescription: { text: "Security-critical Electron binary fuse is disabled or absent." },
      defaultConfiguration: { level: "error" },
    });

    for (const violation of report.fuseReport.violations) {
      results.push({
        ruleId,
        level: "error",
        message: { text: violation },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: (report.fuseReport.binaryPath ?? report.targetPath).replace(/\\/g, "/"),
              },
            },
          },
        ],
      });
    }
  }

  if (report.headerIntegrity && !report.headerIntegrity.valid) {
    const ruleId = "CF-ASAR-001";
    rulesById.set(ruleId, {
      id: ruleId,
      name: "ASAR_HEADER_INTEGRITY",
      shortDescription: { text: "ASAR archive header failed static confinement or bounds validation." },
      defaultConfiguration: { level: "error" },
    });

    for (const violation of report.headerIntegrity.violations) {
      results.push({
        ruleId,
        level: "error",
        message: { text: violation },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: report.targetPath.replace(/\\/g, "/") },
            },
          },
        ],
      });
    }
  }

  const rules = Array.from(rulesById.values()).sort((a, b) => a.id.localeCompare(b.id));

  return {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Ceasefire Defender",
            version: toolVersion,
            informationUri: "https://github.com/omakasekim/ceasefire",
            rules,
          },
        },
        results,
      },
    ],
  };
}
