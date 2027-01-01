import { randomUUID } from "node:crypto";
import { AuditLedger, canonicalJson,                                                      } from "./audit-ledger.js";

                                                                         

                                  
                  
                          
                                 
                      
                   
                   
                
                    
                       
                            
 

                           
                 
                          
                                 
                   
                  
 

                                
                   
                 
                    
 

                                 
                   
                   
                                 
                  
                 
                          
                             
                        
 

                                                                         
                   
                    
                      
                         
                                                              
                            
                            
                 
 

                                    
                     
                      
                             
 

                                   
                   
                    
                                     
                    
                   
                                                                    
                             
                                                                                           
                             
                 
 

const PRIVILEGE_LEVELS                                      = { READ: 1, WRITE: 2, EXECUTE: 3, ADMIN: 4 };

function assertPrivilege(privilege        )       {
  if (!Object.hasOwn(PRIVILEGE_LEVELS, privilege)) throw new Error(`Unknown privilege '${privilege}'`);
}

/** A copy where that is possible; results may hold functions or promises, which cannot be copied. */
function copyResult   (value   )    {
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
function copyAction      (action                        )                         {
  const copy = { ...action, parameters: structuredClone(action.parameters) };
  if ("simulatedResult" in action) copy.simulatedResult = copyResult(action.simulatedResult);
  if ("committedResult" in action) copy.committedResult = copyResult(action.committedResult);
  return copy;
}

/** Glob match in linear space: `*` stays within a segment, `**` crosses them. */
function globMatches(text        , pattern        )          {
  let reachable = new Array         (text.length + 1).fill(false);
  reachable[0] = true;
  for (let p = 0; p < pattern.length; p++) {
    const next = new Array         (text.length + 1).fill(false);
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
          grants                               = new Map();
          denyRules                        = new Map();
          actionJournal                                = new Map();
                   ledger             ;
                   nowFn              ;
                   deterministicIds         ;
          idCounter = 0;

  constructor(options                    = {}) {
    this.nowFn = options.now ?? (() => Date.now());
    this.deterministicIds = options.deterministicIds ?? false;
    this.ledger = new AuditLedger(options.hmacSecret);
  }

          nextId(prefix        )         {
    if (this.deterministicIds) {
      this.idCounter++;
      return `${prefix}_${String(this.idCounter).padStart(8, "0")}`;
    }
    return `${prefix}_${randomUUID()}`;
  }

         registerGrant(grant                                  )                  {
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

    const fullGrant                  = {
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

         revokeGrant(grantId        , reason = "operator_revoked")                  {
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

         revokeAllForSubject(subject        , reason = "subject_revoked")         {
    let count = 0;
    for (const grant of this.grants.values()) {
      if (grant.subject === subject && !grant.revoked) {
        this.revokeGrant(grant.grantId, reason);
        count++;
      }
    }
    return count;
  }

         pruneExpiredGrants(nowMs = this.nowFn())         {
    let pruned = 0;
    for (const [id, grant] of this.grants.entries()) {
      if (grant.expiresAtMs <= nowMs) {
        this.grants.delete(id);
        pruned++;
      }
    }
    return pruned;
  }

         listGrants(includeRevoked = false)                    {
    const out                    = [];
    for (const grant of this.grants.values()) {
      if (includeRevoked || !grant.revoked) {
        out.push({ ...grant });
      }
    }
    return out;
  }

         registerDenyRule(rule                          )           {
    if (!rule.resourcePattern || !this.isSafeResourceIdentifier(rule.resourcePattern, true)) {
      throw new Error(`Invalid deny rule resource pattern: '${rule.resourcePattern}'`);
    }
    assertPrivilege(rule.privilege);
    const fullRule           = {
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

         removeDenyRule(ruleId        )          {
    const existed = this.denyRules.delete(ruleId);
    if (existed) {
      this.ledger.append("DENY_RULE_REMOVED", "operator", { ruleId }, this.nowFn());
    }
    return existed;
  }

         listDenyRules()             {
    return Array.from(this.denyRules.values()).map((r) => ({ ...r }));
  }

  /**
   * Evaluates capability access with explicit-deny precedence, subject scoping,
   * revocation checks, usage quotas, and hostile resource path rejection.
   */
         evaluateAccess(
    resource        ,
    privilege                     ,
    context                = {}
  )                 {
    const now = Number.isFinite(context.nowMs) ? (context.nowMs          ) : this.nowFn();
    const subject = context.subject ?? "default";

    if (!resource || !this.isSafeResourceIdentifier(resource, false)) {
      const decision                 = {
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
        const decision                 = {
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
        const decision                 = {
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

    const decision                 = {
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

         checkAccess(
    resource        ,
    privilege                     ,
    context                
  )          {
    return this.evaluateAccess(resource, privilege, context).allowed;
  }

  /**
   * Proposes an action. Privileged mutations are simulated non-blockingly without halting execution.
   */
         proposeAction                  (
    operation        ,
    parameters         ,
    simulator                         ,
    actor = "default"
  )                                     {
    const now = this.nowFn();
    const actionId = this.nextId("act");
    // The journal keeps its own copy: what is approved is what will be executed.
    const recorded = structuredClone(parameters);
    const simulatedResult = copyResult(simulator(structuredClone(parameters)));

    const record                                     = {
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
      { actionId, operation, parameters: recorded            },
      now
    );
    this.actionJournal.set(actionId, record                    );
    return copyAction(record);
  }

         resolveAction(actionId        , approve         )                   {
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

         commitAction                   (
    actionId        ,
    executor                              
  )                                     {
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
    return copyAction(action)                                      ;
  }

         getPendingActions()                     {
    return Array.from(this.actionJournal.values()).filter((a) => a.status === "SIMULATED").map(copyAction);
  }

         getAction(actionId        )                               {
    const action = this.actionJournal.get(actionId);
    return action && copyAction(action);
  }

         getActionJournal()                     {
    return Array.from(this.actionJournal.values()).map(copyAction);
  }

  /**
   * Deterministically replays APPROVED/COMMITTED actions against pure handlers and
   * checks output equivalence against recorded committedResult values.
   */
         replayActions(
    handlers                                              
  )                     {
    const results                     = [];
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

         getAuditLedger()              {
    return this.ledger;
  }

         exportAuditTrail()                     {
    return this.ledger.getEntries();
  }

         verifyAuditTrail(hmacSecret         )                           {
    return this.ledger.verify(hmacSecret);
  }

          isSafeResourceIdentifier(value        , allowWildcard         )          {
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
          matchesPattern(resource        , pattern        , isDeny         )          {
    if (pattern === "*" || pattern === "**") return true;
    if (!pattern.includes("*")) return resource === pattern;
    if (pattern.endsWith("*") && !pattern.slice(0, -1).includes("*")) {
      return resource.startsWith(pattern.slice(0, -1));
    }
    return globMatches(resource, isDeny && /[^*]\*$/.test(pattern) ? `${pattern}*` : pattern);
  }

          privilegeSatisfied(granted                     , requested                     )          {
    return PRIVILEGE_LEVELS[granted] >= PRIVILEGE_LEVELS[requested];
  }

  /**
   * A deny rule at privilege P blocks requests at privilege P or higher (e.g. denying READ blocks all;
   * denying WRITE blocks WRITE, EXECUTE, ADMIN while still allowing READ if granted).
   */
          denyApplies(denied                     , requested                     )          {
    return PRIVILEGE_LEVELS[requested] >= PRIVILEGE_LEVELS[denied];
  }
}
