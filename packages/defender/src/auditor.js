import { createHmac } from "node:crypto";
import {
  extractAsarArchive,
  verifyAsarHeaderIntegrity,
                            
                                 
} from "./asar.js";
import { inspectElectronFuses,                           } from "./fuses.js";
import { analyzeUnpackedAst,                         } from "./rea-bridge.js";

                                           
                    
                     
                         
                                              
                                    
                                    
                                  
                                            
                            
                                
 

                               
                      
                   
                                  
                          
                      
 

function stableJson(value         )         {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => stableJson(item)).join(",") + "]";
  }
  const obj = value                           ;
  const keys = Object.keys(obj).sort();
  const pairs           = [];
  for (const k of keys) {
    if (obj[k] !== undefined) {
      pairs.push(`${JSON.stringify(k)}:${stableJson(obj[k])}`);
    }
  }
  return "{" + pairs.join(",") + "}";
}

function attachSignatureIfRequested(
  report                          ,
  hmacSecret         
)                           {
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
  targetPath        ,
  options               = {}
)                                    {
  const isAsar = targetPath.endsWith(".asar");
  const blockingReasons           = [];
  const timestamp = options.deterministicTimestamp ?? new Date().toISOString();

  let headerIntegrity                                       ;
  let extraction                                  ;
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
      blockingReasons.push(`Failed to extract ASAR archive: ${(err         ).message}`);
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
  let fuseReport                                  ;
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

  let overallVerdict                            = "PASS";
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
