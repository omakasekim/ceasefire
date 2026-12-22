                                                             

                            
             
               
                                     
                                                                
 

                              
                 
                                      
                            
                    
                       
                                        
                                     
      
     
 

                           
                  
                   
               
           
               
                     
                        
                               
                           
        
      
                           
     
 

function severityToSarifLevel(severity        )                               {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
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
