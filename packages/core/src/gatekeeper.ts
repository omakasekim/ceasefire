import { randomUUID } from "node:crypto";
import { AuditLedger, canonicalJson, type AuditLedgerEntry, type LedgerVerificationResult } from "./audit-ledger.js";

export type CapabilityPrivilege = "READ" | "WRITE" | "EXECUTE" | "ADMIN";

export interface CapabilityGrant {
  grantId: string;
  resourcePattern: string;
  privilege: CapabilityPrivilege;
  expiresAtMs: number;
  subject?: string;
  maxUses?: number;
  uses?: number;
  revoked?: boolean;
  revokedAtMs?: number;
  revocationReason?: string;
}

export interface DenyRule {
  ruleId: string;
  resourcePattern: string;
  privilege: CapabilityPrivilege;
  subject?: string;
  reason?: string;
}

export interface AccessContext {
  subject?: string;
  nowMs?: number;
  consume?: boolean;
}

export interface AccessDecision {
  allowed: boolean;
  resource: string;
  privilege: CapabilityPrivilege;
  subject: string;
  reason: string;
  matchedGrantId?: string;
  matchedDenyRuleId?: string;
  evaluatedAtMs: number;
}

export interface GatekeeperAction<TParams = unknown, TResult = unknown> {
  actionId: string;
  operation: string;
  parameters: TParams;
  submittedAtIso: string;
  status: "SIMULATED" | "APPROVED" | "REJECTED" | "COMMITTED";
  simulatedResult?: TResult;
  committedResult?: TResult;
  actor?: string;
}

export interface GatekeeperOptions {
  now?: () => number;
  hmacSecret?: string;
  deterministicIds?: boolean;
}

export interface ReplayStepResult {
  actionId: string;
  operation: string;
  status: GatekeeperAction["status"];
  replayed: boolean;
  result?: unknown;
  /** For committed actions: the replay gave the recorded result. */
  matchesCommitted?: boolean;
  /** For actions that are approved but not yet committed: it gave the simulated result. */
  matchesSimulated?: boolean;
  error?: string;
}

const PRIVILEGE_LEVELS: Record<CapabilityPrivilege, number> = { READ: 1, WRITE: 2, EXECUTE: 3, ADMIN: 4 };

function assertPrivilege(privilege: string): void {
  if (!Object.hasOwn(PRIVILEGE_LEVELS, privilege)) throw new Error(`Unknown privilege '${privilege}'`);
}

/** A copy where that is possible; results may hold functions or promises, which cannot be copied. */
function copyResult<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return value;
  }
}

/**
 * Callers get copies of journal entries. With the entry itself, the code that proposed an
 * action could set its status to APPROVED, or swap the parameters after the approval.
 */
function copyAction<P, R>(action: GatekeeperAction<P, R>): GatekeeperAction<P, R> {
  const copy = { ...action, parameters: structuredClone(action.parameters) };
  if ("simulatedResult" in action) copy.simulatedResult = copyResult(action.simulatedResult);
  if ("committedResult" in action) copy.committedResult = copyResult(action.committedResult);
  return copy;
}

/** Glob match in linear space: `*` stays within a segment, `**` crosses them. */
function globMatches(text: string, pattern: string): boolean {
  let reachable = new Array<boolean>(text.length + 1).fill(false);
  reachable[0] = true;
  for (let p = 0; p < pattern.length; p++) {
    const next = new Array<boolean>(text.length + 1).fill(false);
    if (pattern[p] === "*") {
      const deep = pattern[p + 1] === "*";
      if (deep) p++;
      let open = false;
      for (let t = 0; t <= text.length; t++) {
        open = reachable[t] || (open && (deep || text[t - 1] !== "/"));
        next[t] = open;
      }
    } else {
      for (let t = 0; t < text.length; t++) next[t + 1] = reachable[t] && text[t] === pattern[p];
    }
    reachable = next;
  }
  return reachable[text.length];
}

/**
 * Ceasefire Gatekeeper Mesh: enforces local-first capability boundaries, explicit deny rules,
 * grant revocation, non-blocking two-phase simulation, and a tamper-evident hash-chained audit ledger.
 */
export class GatekeeperMesh {
  private grants: Map<string, CapabilityGrant> = new Map();
  private denyRules: Map<string, DenyRule> = new Map();
  private actionJournal: Map<string, GatekeeperAction> = new Map();
  private readonly ledger: AuditLedger;
  private readonly nowFn: () => number;
  private readonly deterministicIds: boolean;
  private idCounter = 0;

  constructor(options: GatekeeperOptions = {}) {
    this.nowFn = options.now ?? (() => Date.now());
    this.deterministicIds = options.deterministicIds ?? false;
    this.ledger = new AuditLedger(options.hmacSecret);
  }

  private nextId(prefix: string): string {
    if (this.deterministicIds) {
      this.idCounter++;
      return `${prefix}_${String(this.idCounter).padStart(8, "0")}`;
    }
    return `${prefix}_${randomUUID()}`;
  }

  public registerGrant(grant: Omit<CapabilityGrant, "grantId">): CapabilityGrant {
    if (!grant.resourcePattern || !this.isSafeResourceIdentifier(grant.resourcePattern, true)) {
      throw new Error(`Invalid capability resource pattern: '${grant.resourcePattern}'`);
    }
    if (grant.maxUses !== undefined && (!Number.isInteger(grant.maxUses) || grant.maxUses < 1)) {
      throw new Error("maxUses must be a positive integer");
    }
    assertPrivilege(grant.privilege);
    if (typeof grant.expiresAtMs !== "number" || Number.isNaN(grant.expiresAtMs)) {
      throw new Error("expiresAtMs must be a number; a grant without a valid end would never expire");
    }

    const fullGrant: CapabilityGrant = {
      ...grant,
      grantId: this.nextId("grant"),
      uses: grant.uses ?? 0,
      revoked: grant.revoked ?? false,
    };
    this.grants.set(fullGrant.grantId, fullGrant);

    this.ledger.append(
      "GRANT_REGISTERED",
      fullGrant.subject ?? "default",
      {
        grantId: fullGrant.grantId,
        resourcePattern: fullGrant.resourcePattern,
        privilege: fullGrant.privilege,
        expiresAtMs: fullGrant.expiresAtMs,
        maxUses: fullGrant.maxUses ?? null,
      },
      this.nowFn()
    );

    return { ...fullGrant };
  }

  public revokeGrant(grantId: string, reason = "operator_revoked"): CapabilityGrant {
    const grant = this.grants.get(grantId);
    if (!grant) {
      throw new Error(`Grant '${grantId}' not found`);
    }
    if (!grant.revoked) {
      grant.revoked = true;
      grant.revokedAtMs = this.nowFn();
      grant.revocationReason = reason;

      this.ledger.append(
        "GRANT_REVOKED",
        grant.subject ?? "default",
        {
          grantId,
          resourcePattern: grant.resourcePattern,
          reason,
        },
        grant.revokedAtMs
      );
    }
    return { ...grant };
  }

  public revokeAllForSubject(subject: string, reason = "subject_revoked"): number {
    let count = 0;
    for (const grant of this.grants.values()) {
      if (grant.subject === subject && !grant.revoked) {
        this.revokeGrant(grant.grantId, reason);
        count++;
      }
    }
    return count;
  }

  public pruneExpiredGrants(nowMs = this.nowFn()): number {
    let pruned = 0;
    for (const [id, grant] of this.grants.entries()) {
      if (grant.expiresAtMs <= nowMs) {
        this.grants.delete(id);
        pruned++;
      }
    }
    return pruned;
  }

  public listGrants(includeRevoked = false): CapabilityGrant[] {
    const out: CapabilityGrant[] = [];
    for (const grant of this.grants.values()) {
      if (includeRevoked || !grant.revoked) {
        out.push({ ...grant });
      }
    }
    return out;
  }

  public registerDenyRule(rule: Omit<DenyRule, "ruleId">): DenyRule {
    if (!rule.resourcePattern || !this.isSafeResourceIdentifier(rule.resourcePattern, true)) {
      throw new Error(`Invalid deny rule resource pattern: '${rule.resourcePattern}'`);
    }
    assertPrivilege(rule.privilege);
    const fullRule: DenyRule = {
      ...rule,
      ruleId: this.nextId("deny"),
    };
    this.denyRules.set(fullRule.ruleId, fullRule);

    this.ledger.append(
      "DENY_RULE_REGISTERED",
      fullRule.subject ?? "*",
      {
        ruleId: fullRule.ruleId,
        resourcePattern: fullRule.resourcePattern,
        privilege: fullRule.privilege,
        reason: fullRule.reason ?? "explicit_deny",
      },
      this.nowFn()
    );

    return { ...fullRule };
  }

  public removeDenyRule(ruleId: string): boolean {
    const existed = this.denyRules.delete(ruleId);
    if (existed) {
      this.ledger.append("DENY_RULE_REMOVED", "operator", { ruleId }, this.nowFn());
    }
    return existed;
  }

  public listDenyRules(): DenyRule[] {
    return Array.from(this.denyRules.values()).map((r) => ({ ...r }));
  }

  /**
   * Evaluates capability access with explicit-deny precedence, subject scoping,
   * revocation checks, usage quotas, and hostile resource path rejection.
   */
  public evaluateAccess(
    resource: string,
    privilege: CapabilityPrivilege,
    context: AccessContext = {}
  ): AccessDecision {
    const now = Number.isFinite(context.nowMs) ? (context.nowMs as number) : this.nowFn();
    const subject = context.subject ?? "default";

    if (!resource || !this.isSafeResourceIdentifier(resource, false)) {
      const decision: AccessDecision = {
        allowed: false,
        resource,
        privilege,
        subject,
        reason: "Rejected malformed or traversal-bearing resource identifier",
        evaluatedAtMs: now,
      };
      this.ledger.append(
        "ACCESS_DENIED",
        subject,
        { resource, privilege, reason: decision.reason },
        now
      );
      return decision;
    }

    // 1. Explicit Deny rules always take precedence over Allow grants
    for (const rule of this.denyRules.values()) {
      const subjectMatches = !rule.subject || rule.subject === "*" || rule.subject === subject;
      if (
        subjectMatches &&
        this.matchesPattern(resource, rule.resourcePattern, true) &&
        this.denyApplies(rule.privilege, privilege)
      ) {
        const decision: AccessDecision = {
          allowed: false,
          resource,
          privilege,
          subject,
          reason: rule.reason ?? `Blocked by explicit deny rule '${rule.ruleId}'`,
          matchedDenyRuleId: rule.ruleId,
          evaluatedAtMs: now,
        };
        this.ledger.append(
          "ACCESS_DENIED",
          subject,
          { resource, privilege, matchedDenyRuleId: rule.ruleId, reason: decision.reason },
          now
        );
        return decision;
      }
    }

    // 2. Match active, non-revoked, non-expired, quota-available Allow grants
    for (const grant of this.grants.values()) {
      if (grant.revoked) continue;
      if (grant.expiresAtMs <= now) continue;
      if (grant.subject && grant.subject !== "*" && grant.subject !== subject) continue;
      if (grant.maxUses !== undefined && (grant.uses ?? 0) >= grant.maxUses) continue;

      if (
        this.matchesPattern(resource, grant.resourcePattern, false) &&
        this.privilegeSatisfied(grant.privilege, privilege)
      ) {
        if (context.consume) {
          grant.uses = (grant.uses ?? 0) + 1;
        }
        const decision: AccessDecision = {
          allowed: true,
          resource,
          privilege,
          subject,
          reason: `Authorized by grant '${grant.grantId}'`,
          matchedGrantId: grant.grantId,
          evaluatedAtMs: now,
        };
        this.ledger.append(
          "ACCESS_ALLOWED",
          subject,
          { resource, privilege, matchedGrantId: grant.grantId },
          now
        );
        return decision;
      }
    }

    const decision: AccessDecision = {
      allowed: false,
      resource,
      privilege,
      subject,
      reason: "No matching active capability grant (default deny)",
      evaluatedAtMs: now,
    };
    this.ledger.append(
      "ACCESS_DENIED",
      subject,
      { resource, privilege, reason: decision.reason },
      now
    );
    return decision;
  }

  public checkAccess(
    resource: string,
    privilege: CapabilityPrivilege,
    context?: AccessContext
  ): boolean {
    return this.evaluateAccess(resource, privilege, context).allowed;
  }

  /**
   * Proposes an action. Privileged mutations are simulated non-blockingly without halting execution.
   */
  public proposeAction<TParams, TResult>(
    operation: string,
    parameters: TParams,
    simulator: (p: TParams) => TResult,
    actor = "default"
  ): GatekeeperAction<TParams, TResult> {
    const now = this.nowFn();
    const actionId = this.nextId("act");
    // The journal keeps its own copy: what is approved is what will be executed.
    const recorded = structuredClone(parameters);
    const simulatedResult = copyResult(simulator(structuredClone(parameters)));

    const record: GatekeeperAction<TParams, TResult> = {
      actionId,
      operation,
      parameters: recorded,
      submittedAtIso: new Date(now).toISOString(),
      status: "SIMULATED",
      simulatedResult,
      actor,
    };

    // First the ledger: parameters that it cannot record must not leave an action to approve.
    this.ledger.append(
      "ACTION_PROPOSED",
      actor,
      { actionId, operation, parameters: recorded as unknown },
      now
    );
    this.actionJournal.set(actionId, record as GatekeeperAction);
    return copyAction(record);
  }

  public resolveAction(actionId: string, approve: boolean): GatekeeperAction {
    const action = this.actionJournal.get(actionId);
    if (!action) throw new Error(`Action '${actionId}' not found in journal`);

    if (action.status !== "SIMULATED") {
      throw new Error(`Action '${actionId}' is already resolved to '${action.status}'`);
    }

    const now = this.nowFn();
    if (approve) {
      action.status = "APPROVED";
      this.ledger.append(
        "ACTION_APPROVED",
        action.actor ?? "default",
        { actionId, operation: action.operation },
        now
      );
    } else {
      action.status = "REJECTED";
      this.ledger.append(
        "ACTION_REJECTED",
        action.actor ?? "default",
        { actionId, operation: action.operation },
        now
      );
    }

    return copyAction(action);
  }

  public commitAction<TResult = unknown>(
    actionId: string,
    executor: (params: unknown) => TResult
  ): GatekeeperAction<unknown, TResult> {
    const action = this.actionJournal.get(actionId);
    if (!action) throw new Error(`Action '${actionId}' not found in journal`);
    if (action.status !== "APPROVED") {
      throw new Error(`Action '${actionId}' must be APPROVED before commit (current: '${action.status}')`);
    }

    const result = executor(structuredClone(action.parameters));
    action.status = "COMMITTED";
    action.committedResult = result;
    this.ledger.append(
      "ACTION_COMMITTED",
      action.actor ?? "default",
      { actionId, operation: action.operation },
      this.nowFn()
    );
    return copyAction(action) as GatekeeperAction<unknown, TResult>;
  }

  public getPendingActions(): GatekeeperAction[] {
    return Array.from(this.actionJournal.values()).filter((a) => a.status === "SIMULATED").map(copyAction);
  }

  public getAction(actionId: string): GatekeeperAction | undefined {
    const action = this.actionJournal.get(actionId);
    return action && copyAction(action);
  }

  public getActionJournal(): GatekeeperAction[] {
    return Array.from(this.actionJournal.values()).map(copyAction);
  }

  /**
   * Deterministically replays APPROVED/COMMITTED actions against pure handlers and
   * checks output equivalence against recorded committedResult values.
   */
  public replayActions(
    handlers: Record<string, (params: unknown) => unknown>
  ): ReplayStepResult[] {
    const results: ReplayStepResult[] = [];
    for (const action of this.actionJournal.values()) {
      if (action.status !== "APPROVED" && action.status !== "COMMITTED") {
        results.push({
          actionId: action.actionId,
          operation: action.operation,
          status: action.status,
          replayed: false,
        });
        continue;
      }

      const handler = Object.hasOwn(handlers, action.operation) ? handlers[action.operation] : undefined;
      if (!handler) {
        results.push({
          actionId: action.actionId,
          operation: action.operation,
          status: action.status,
          replayed: false,
          error: `No replay handler registered for operation '${action.operation}'`,
        });
        continue;
      }

      const result = handler(structuredClone(action.parameters));
      const committed = action.status === "COMMITTED";
      const matches =
        canonicalJson(result) === canonicalJson(committed ? action.committedResult : action.simulatedResult);
      results.push({
        actionId: action.actionId,
        operation: action.operation,
        status: action.status,
        replayed: true,
        result,
        ...(committed ? { matchesCommitted: matches } : { matchesSimulated: matches }),
      });
    }
    return results;
  }

  public getAuditLedger(): AuditLedger {
    return this.ledger;
  }

  public exportAuditTrail(): AuditLedgerEntry[] {
    return this.ledger.getEntries();
  }

  public verifyAuditTrail(hmacSecret?: string): LedgerVerificationResult {
    return this.ledger.verify(hmacSecret);
  }

  private isSafeResourceIdentifier(value: string, allowWildcard: boolean): boolean {
    if (value.length === 0 || value.length > 512) return false;
    // Reject NUL bytes and ASCII control characters
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) return false;
    }
    if (value.includes("\\")) return false;
    const segments = value.split("/");
    for (const seg of segments) {
      // Empty segments ("a//b", "a/b/") would let "edge/kv//secrets/x" dodge a deny rule
      // for "edge/kv/secrets/*" while still matching a broader "edge/kv/**" grant.
      if (seg === "" || seg === ".." || seg === ".") return false;
      if (!allowWildcard && seg.includes("*")) return false;
    }
    return true;
  }

  /**
   * A single trailing `*` matches everything below its prefix ("db/*" covers "db/a/b").
   * When there are more wildcards before it, it stays within one segment in a grant, but
   * still covers everything below in a deny rule: a rule must not protect less than it seems.
   */
  private matchesPattern(resource: string, pattern: string, isDeny: boolean): boolean {
    if (pattern === "*" || pattern === "**") return true;
    if (!pattern.includes("*")) return resource === pattern;
    if (pattern.endsWith("*") && !pattern.slice(0, -1).includes("*")) {
      return resource.startsWith(pattern.slice(0, -1));
    }
    return globMatches(resource, isDeny && /[^*]\*$/.test(pattern) ? `${pattern}*` : pattern);
  }

  private privilegeSatisfied(granted: CapabilityPrivilege, requested: CapabilityPrivilege): boolean {
    return PRIVILEGE_LEVELS[granted] >= PRIVILEGE_LEVELS[requested];
  }

  /**
   * A deny rule at privilege P blocks requests at privilege P or higher (e.g. denying READ blocks all;
   * denying WRITE blocks WRITE, EXECUTE, ADMIN while still allowing READ if granted).
   */
  private denyApplies(denied: CapabilityPrivilege, requested: CapabilityPrivilege): boolean {
    return PRIVILEGE_LEVELS[requested] >= PRIVILEGE_LEVELS[denied];
  }
}
