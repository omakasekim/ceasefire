import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { GatekeeperMesh } from "@ceasefire/core";
import {
  analyzeUnpackedAst,
  buildFuseWirePayload,
  inspectElectronFuses,
  verifyAsarHeaderIntegrity,
} from "@ceasefire/defender";
import { detectChallenge, HysteresisTracker } from "@ceasefire/waf";
import type { AttackDefenseEvent } from "./visualizer.js";

function hostileArchive(): Buffer {
  const header = Buffer.from(JSON.stringify({ files: { "..": { files: { "evil.js": { size: 4, offset: "0" } } } } }));
  const padded = Math.ceil(header.length / 4) * 4;
  const out = Buffer.alloc(16 + padded + 4);
  out.writeUInt32LE(4, 0);
  out.writeUInt32LE(8 + padded, 4);
  out.writeUInt32LE(4 + padded, 8);
  out.writeUInt32LE(header.length, 12);
  header.copy(out, 16);
  out.write("evil", 16 + padded);
  return out;
}

/**
 * Runs five harmless attacks against the real defenses in a temporary folder. The status
 * of each row is what happened just now; a defense that fails is reported as BREACHED.
 */
export async function runAttackSimulation(): Promise<AttackDefenseEvent[]> {
  const events: AttackDefenseEvent[] = [];
  const record = (
    stopped: boolean,
    status: AttackDefenseEvent["status"],
    event: Omit<AttackDefenseEvent, "status">
  ) => events.push({ ...event, status: stopped ? status : "BREACHED" });

  const dir = await mkdtemp(join(tmpdir(), "ceasefire-simulation-"));
  try {
    const archive = join(dir, "app.asar");
    await writeFile(archive, hostileArchive());
    const header = await verifyAsarHeaderIntegrity(archive);
    record(!header.valid, "BLOCKED", {
      phase: "Archive Traversal",
      offenseVector: "ASAR entry ../evil.js",
      defenseMechanism: "verifyAsarHeaderIntegrity()",
      details: header.violations.join("; "),
    });

    const binary = join(dir, "electron");
    await writeFile(binary, buildFuseWirePayload({ runAsNode: true, onlyLoadAppFromAsar: false }));
    const fuses = await inspectElectronFuses(binary);
    record(fuses.fusesFound && !fuses.allSecurityCriticalPassing, "BLOCKED", {
      phase: "Binary Hardening",
      offenseVector: "runAsNode on, onlyLoadAppFromAsar off",
      defenseMechanism: "inspectElectronFuses()",
      details: fuses.violations.join("; "),
    });

    await writeFile(join(dir, "main.js"), "new BrowserWindow({webPreferences:{nodeIntegration:!0}});\n");
    const scan = await analyzeUnpackedAst(dir);
    record(scan.alerts.some((a) => a.ruleId === "CF-ELEC-001"), "INTERCEPTED", {
      phase: "Code Injection",
      offenseVector: "Minified nodeIntegration:!0",
      defenseMechanism: "analyzeUnpackedAst()",
      details: `Security score ${scan.securityScore}/100`,
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }

  const flap = new HysteresisTracker(false).observe(true);
  const challenge = detectChallenge(403, { "cf-mitigated": "challenge" }, "", 0);
  record(flap.isFlapSuppressed && challenge.isChallengeInterstitial, "MITIGATED", {
    phase: "Edge State Spoofing",
    offenseVector: "One-tick flip and a challenge page",
    defenseMechanism: "HysteresisTracker, detectChallenge()",
    details: `Flip held back; challenge from ${challenge.vendor}`,
  });

  const mesh = new GatekeeperMesh({ now: () => 0, deterministicIds: true });
  const denied = !mesh.checkAccess("database/users", "ADMIN");
  let executed = false;
  const action = mesh.proposeAction("database/drop_table", { table: "users" }, () => "simulated");
  action.status = "APPROVED"; // the attacker approves its own action
  try {
    mesh.commitAction(action.actionId, () => {
      executed = true;
    });
  } catch {
    // expected: only an operator can approve
  }
  record(denied && !executed, "BLOCKED", {
    phase: "Privilege Escalation",
    offenseVector: "Self-approved database/drop_table",
    defenseMechanism: "GatekeeperMesh",
    details: "Access denied by default; commit refused without approval",
  });

  return events;
}
