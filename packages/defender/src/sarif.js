import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { compareUtf8 } from "./asar.js";
                                                             

                            
             
               
                                     
                                                                
 

                              
                 
                                      
                            
                    
                       
                                        
                                                           
      
     
 

                           
                  
                   
               
           
               
                     
                        
                               
                           
        
      
                           
     
 

function severityToSarifLevel(severity        )                               {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
}

/** SARIF wants a URI, so blanks, `#` and `%` in a file name must be encoded. */
function toUri(path        )         {
  if (isAbsolute(path)) return pathToFileURL(path).href;
  return path.split("/").map(encodeURIComponent).join("/");
}

/**
 * Converts a Ceasefire DefenseAttestationReport into a SARIF v2.1.0 log suitable for
 * CI code scanning upload and deterministic security gate evaluation.
 */
export function toSarifReport(
  report                          ,
  toolVersion = "0.3.1"
)           {
  const rulesById = new Map                   ();
  const results                = [];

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
            artifactLocation: { uri: toUri(alert.file) },
            ...(alert.line !== undefined ? { region: { startLine: alert.line, ...(alert.column ? { startColumn: alert.column } : {}) } } : {}),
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
                uri: toUri(report.fuseReport.binaryPath ?? report.targetPath),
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
              artifactLocation: { uri: toUri(report.targetPath) },
            },
          },
        ],
      });
    }
  }

  // Every other reason for a BLOCK, so that no failed audit gives an empty result list.
  const covered = new Set([
    ...(report.fuseReport?.violations ?? []),
    ...(report.headerIntegrity?.violations ?? []),
  ]);
  for (const reason of report.blockingReasons) {
    if (covered.has(reason) || reason.startsWith("[")) continue;
    const ruleId = "CF-AUDIT-001";
    rulesById.set(ruleId, {
      id: ruleId,
      name: "AUDIT_BLOCKED",
      shortDescription: { text: "The audit could not pass the target." },
      defaultConfiguration: { level: "error" },
    });
    results.push({
      ruleId,
      level: "error",
      message: { text: reason },
      locations: [{ physicalLocation: { artifactLocation: { uri: toUri(report.targetPath) } } }],
    });
  }

  const rules = Array.from(rulesById.values()).sort((a, b) => compareUtf8(a.id, b.id));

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
