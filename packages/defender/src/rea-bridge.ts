import { readFile, readdir } from "node:fs/promises";
import { join, relative, posix, sep } from "node:path";
import { compareUtf8 } from "./asar.js";

export interface AstVulnerabilityAlert {
  ruleId?: string;
  file: string;
  line?: number;
  column?: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  category: "ELECTRON_MISCONFIG" | "IPC_EXPOSURE" | "REMOTE_CODE_EXEC" | "PROTOTYPE_POLLUTION";
  description: string;
  snippet?: string;
}

export interface AstAnalysisSummary {
  scannedFiles: number;
  totalAlerts: number;
  alerts: AstVulnerabilityAlert[];
  securityScore: number; // 0 - 100
  ruleCounts?: Record<string, number>;
  /** Folders that were not read, such as `node_modules`; they may hold anything. */
  skippedDirectories?: string[];
}

export interface AstAnalysisOptions {
  relativePaths?: boolean;
  /** Also reads `node_modules`. */
  includeDependencies?: boolean;
  /**
   * Honours `// ceasefire:ignore`. Only for your own sources: in an application from
   * someone else the comment would let the audited code silence the audit.
   */
  honorIgnoreComments?: boolean;
}

interface StaticRule {
  ruleId: string;
  severity: AstVulnerabilityAlert["severity"];
  category: AstVulnerabilityAlert["category"];
  pattern: RegExp;
  description: string;
  allowIgnoreComment?: boolean;
}

const STATIC_RULES: StaticRule[] = [
  {
    ruleId: "CF-ELEC-001",
    severity: "CRITICAL",
    category: "ELECTRON_MISCONFIG",
    pattern: /nodeIntegration["']?\s*:\s*(?:true\b|!0)/i,
    description: "nodeIntegration is explicitly enabled; renderer has direct OS access.",
  },
  {
    ruleId: "CF-ELEC-002",
    severity: "CRITICAL",
    category: "ELECTRON_MISCONFIG",
    pattern: /contextIsolation["']?\s*:\s*(?:false\b|!1)/i,
    description: "contextIsolation is disabled; prototype pollution can bridge renderer to preload.",
  },
  {
    ruleId: "CF-ELEC-003",
    severity: "CRITICAL",
    category: "ELECTRON_MISCONFIG",
    pattern: /webSecurity["']?\s*:\s*(?:false\b|!1)/i,
    description: "webSecurity is disabled; same-origin policy enforcement is bypassed.",
  },
  {
    ruleId: "CF-ELEC-004",
    severity: "HIGH",
    category: "ELECTRON_MISCONFIG",
    pattern: /\bsandbox["']?\s*:\s*(?:false\b|!1)/i,
    description: "Chromium renderer OS sandbox is explicitly disabled.",
  },
  {
    ruleId: "CF-ELEC-005",
    severity: "HIGH",
    category: "ELECTRON_MISCONFIG",
    pattern: /(?:allowRunningInsecureContent|enableRemoteModule)["']?\s*:\s*(?:true\b|!0)/i,
    description: "Deprecated insecure Electron webPreference (allowRunningInsecureContent / enableRemoteModule) enabled.",
  },
  {
    ruleId: "CF-ELEC-006",
    severity: "HIGH",
    category: "ELECTRON_MISCONFIG",
    pattern: /shell\.openExternal\s*\(/i,
    description: "shell.openExternal sink detected; requires strict http/https protocol whitelist.",
  },
  {
    ruleId: "CF-RCE-001",
    severity: "HIGH",
    category: "REMOTE_CODE_EXEC",
    pattern: /\b(?:eval|new\s+Function)\s*\(/i,
    description: "Dynamic code generation or eval invocation detected.",
    allowIgnoreComment: true,
  },
  {
    ruleId: "CF-RCE-002",
    severity: "HIGH",
    category: "REMOTE_CODE_EXEC",
    pattern: /(?:child_process["']\s*\)\s*\.\s*(?:exec|execSync)\s*\(|\bshell["']?\s*:\s*(?:true\b|!0))/i,
    description: "Shell-invoking child_process sink detected; vulnerable to command injection.",
    allowIgnoreComment: true,
  },
  {
    ruleId: "CF-IPC-001",
    severity: "MEDIUM",
    category: "IPC_EXPOSURE",
    pattern: /ipcRenderer\.sendSync\s*\(/i,
    description: "Synchronous IPC communication detected; potential denial-of-service vector.",
  },
  {
    ruleId: "CF-IPC-002",
    severity: "CRITICAL",
    category: "IPC_EXPOSURE",
    pattern: /contextBridge\.exposeInMainWorld\s*\([^)]{0,2000}?(?:\bipcRenderer\b|\brequire\b)/i,
    description: "contextBridge exposes raw ipcRenderer or require directly into renderer global scope.",
  },
  {
    ruleId: "CF-PROTO-001",
    severity: "HIGH",
    category: "PROTOTYPE_POLLUTION",
    pattern: /(?:__proto__["']?\s*(?::|=(?!=))|constructor\s*\[\s*["']prototype["']\s*\]|Object\.prototype\s*\[[^\]]{1,200}\]\s*=(?!=))/i,
    description: "Direct prototype mutation or __proto__ sink detected; potential prototype pollution vector.",
    allowIgnoreComment: true,
  },
];

const MAX_SNIPPET_CHARS = 160;

/** The line around a finding; a minified bundle is one line of megabytes. */
function snippetAround(line: string, at: number): string {
  const text = line.trim();
  if (text.length <= MAX_SNIPPET_CHARS) return text;
  const start = Math.max(0, at - 40);
  return `${start > 0 ? "..." : ""}${line.slice(start, start + MAX_SNIPPET_CHARS).trim()}...`;
}

/**
 * Searches JavaScript, TypeScript and HTML files line by line for the patterns above.
 * It does not parse the code: a setting that is split over lines, computed or hidden
 * in a string is not found, and one in a comment is reported.
 */
export async function analyzeUnpackedAst(
  extractedDir: string,
  options: AstAnalysisOptions = {}
): Promise<AstAnalysisSummary> {
  const alerts: AstVulnerabilityAlert[] = [];
  const ruleCounts: Record<string, number> = {};
  const skippedDirectories: string[] = [];
  let scannedFiles = 0;

  async function walk(dir: string) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => compareUtf8(a.name, b.name));

    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" || (entry.name === "node_modules" && !options.includeDependencies)) {
          skippedDirectories.push(relative(extractedDir, fullPath).split(sep).join(posix.sep));
        } else {
          await walk(fullPath);
        }
      } else if (entry.isFile() && /\.(?:[cm]?[jt]sx?|html?)$/i.test(entry.name)) {
        scannedFiles++;
        const content = await readFile(fullPath, "utf-8");
        const lines = content.split("\n");
        const reportedFile = options.relativePaths
          ? relative(extractedDir, fullPath).split(sep).join(posix.sep)
          : fullPath;

        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          const lineNum = i + 1;

          for (const rule of STATIC_RULES) {
            if (
              options.honorIgnoreComments &&
              rule.allowIgnoreComment &&
              line.includes("// ceasefire:ignore")
            ) {
              continue;
            }
            const match = rule.pattern.exec(line);
            if (match) {
              ruleCounts[rule.ruleId] = (ruleCounts[rule.ruleId] ?? 0) + 1;
              alerts.push({
                ruleId: rule.ruleId,
                file: reportedFile,
                line: lineNum,
                column: match.index + 1,
                severity: rule.severity,
                category: rule.category,
                description: rule.description,
                snippet: snippetAround(line, match.index),
              });
            }
          }
        }
      }
    }
  }

  await walk(extractedDir);

  // Compute security score: starts at 100, drops per alert severity
  let penalty = 0;
  for (const alert of alerts) {
    if (alert.severity === "CRITICAL") penalty += 35;
    else if (alert.severity === "HIGH") penalty += 15;
    else if (alert.severity === "MEDIUM") penalty += 5;
    else penalty += 2;
  }

  const securityScore = Math.max(0, 100 - penalty);

  return {
    scannedFiles,
    totalAlerts: alerts.length,
    alerts,
    securityScore,
    ruleCounts,
    skippedDirectories,
  };
}
