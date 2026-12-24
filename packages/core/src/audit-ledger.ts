import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const GENESIS_HASH = "0".repeat(64);

export type AuditEventType =
  | "GRANT_REGISTERED"
  | "GRANT_REVOKED"
  | "DENY_RULE_REGISTERED"
  | "DENY_RULE_REMOVED"
  | "ACCESS_ALLOWED"
  | "ACCESS_DENIED"
  | "ACTION_PROPOSED"
  | "ACTION_APPROVED"
  | "ACTION_REJECTED"
  | "ACTION_COMMITTED"
  | "CUSTOM";

export interface AuditLedgerEntry {
  seq: number;
  timestampMs: number;
  eventType: AuditEventType;
  actor: string;
  payload: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  hmacTag?: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  checkedEntries: number;
  headHash: string;
  errors: string[];
}

/**
 * Deterministic canonical JSON serializer with recursively sorted keys.
 * Guarantees byte-identical output across runtimes and operating systems.
 * Follows JSON.stringify semantics for values JSON cannot hold: `toJSON()` is honoured
 * (Dates become ISO strings), undefined / functions / symbols are dropped from objects
 * and become `null` inside arrays.
 */
export function canonicalJson(value: unknown): string {
  return canonicalJsonValue(value) ?? "null";
}

function canonicalJsonValue(input: unknown): string | undefined {
  let value = input;
  if (value !== null && typeof value === "object" && typeof (value as { toJSON?: unknown }).toJSON === "function") {
    value = (value as { toJSON: () => unknown }).toJSON();
  }
  if (value === undefined || typeof value === "function" || typeof value === "symbol") {
    return undefined;
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJsonValue(item) ?? "null").join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const v = canonicalJsonValue(obj[key]);
    if (v !== undefined) {
      pairs.push(`${JSON.stringify(key)}:${v}`);
    }
  }
  return "{" + pairs.join(",") + "}";
}

/**
 * SHA-256 over canonicalJson({ seq, timestampMs, eventType, actor, payload, prevHash }),
 * built by concatenation (keys in sorted order) around an already-canonical payload so
 * append() serializes the payload once instead of three times.
 */
function hashEntryPreimage(
  seq: number,
  timestampMs: number,
  eventType: AuditEventType,
  actor: string,
  payloadJson: string,
  prevHash: string
): string {
  const fields: Array<[string, string | undefined]> = [
    ["actor", canonicalJsonValue(actor)],
    ["eventType", canonicalJsonValue(eventType)],
    ["payload", payloadJson],
    ["prevHash", canonicalJsonValue(prevHash)],
    ["seq", canonicalJsonValue(seq)],
    ["timestampMs", canonicalJsonValue(timestampMs)],
  ];
  const preimage =
    "{" +
    fields
      .filter((f): f is [string, string] => f[1] !== undefined)
      .map(([k, v]) => `"${k}":${v}`)
      .join(",") +
    "}";
  return createHash("sha256").update(preimage).digest("hex");
}

function computeEntryHash(
  seq: number,
  timestampMs: number,
  eventType: AuditEventType,
  actor: string,
  payload: Record<string, unknown>,
  prevHash: string
): string {
  return hashEntryPreimage(seq, timestampMs, eventType, actor, canonicalJson(payload), prevHash);
}

function computeEntryHmac(entryHash: string, secret: string): string {
  return createHmac("sha256", secret).update(entryHash).digest("hex");
}

/**
 * Append-only, tamper-evident hash-chained audit ledger with optional HMAC-SHA256 authentication.
 */
export class AuditLedger {
  private entries: AuditLedgerEntry[] = [];
  private readonly hmacSecret?: string;

  constructor(hmacSecret?: string) {
    this.hmacSecret = hmacSecret;
  }

  public append(
    eventType: AuditEventType,
    actor: string,
    payload: Record<string, unknown>,
    timestampMs = Date.now()
  ): AuditLedgerEntry {
    const seq = this.entries.length;
    const prevHash = seq === 0 ? GENESIS_HASH : this.entries[seq - 1].entryHash;
    const payloadJson = canonicalJson(payload);
    const clonedPayload = JSON.parse(payloadJson) as Record<string, unknown>;
    // canonicalJson is idempotent on its own output, so hashing payloadJson equals hashing clonedPayload
    const entryHash = hashEntryPreimage(seq, timestampMs, eventType, actor, payloadJson, prevHash);

    const entry: AuditLedgerEntry = {
      seq,
      timestampMs,
      eventType,
      actor,
      payload: clonedPayload,
      prevHash,
      entryHash,
    };

    if (this.hmacSecret) {
      entry.hmacTag = computeEntryHmac(entryHash, this.hmacSecret);
    }

    this.entries.push(entry);
    return { ...entry, payload: JSON.parse(payloadJson) as Record<string, unknown> };
  }

  public getEntries(): AuditLedgerEntry[] {
    return this.entries.map((e) => ({
      ...e,
      payload: JSON.parse(canonicalJson(e.payload)) as Record<string, unknown>,
    }));
  }

  public getLatestHash(): string {
    return this.entries.length === 0 ? GENESIS_HASH : this.entries[this.entries.length - 1].entryHash;
  }

  public size(): number {
    return this.entries.length;
  }

  public verify(hmacSecret = this.hmacSecret): LedgerVerificationResult {
    return verifyLedger(this.entries, hmacSecret);
  }

  public toJSON(): string {
    return canonicalJson({
      genesisHash: GENESIS_HASH,
      headHash: this.getLatestHash(),
      entries: this.entries,
    });
  }
}

/**
 * Independently verifies a hash-chained audit ledger for continuity, digest integrity,
 * sequence monotonicity, and optional constant-time HMAC-SHA256 authenticity. Entries cut
 * off at the end leave a valid shorter chain; only `expectedHeadHash`, kept elsewhere,
 * reveals that.
 */
export function verifyLedger(
  entries: AuditLedgerEntry[],
  hmacSecret?: string,
  expectedHeadHash?: string
): LedgerVerificationResult {
  const errors: string[] = [];

  if (!Array.isArray(entries)) {
    return {
      valid: false,
      checkedEntries: 0,
      headHash: GENESIS_HASH,
      errors: ["Ledger entries must be an array"],
    };
  }

  let expectedPrevHash = GENESIS_HASH;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object") {
      errors.push(`Entry ${i} is malformed`);
      continue;
    }

    if (entry.seq !== i) {
      errors.push(`Sequence mismatch at index ${i}: expected ${i}, got ${entry.seq}`);
    }

    if (entry.prevHash !== expectedPrevHash) {
      errors.push(
        `Hash chain break at seq ${i}: expected prevHash ${expectedPrevHash}, got ${entry.prevHash}`
      );
    }

    const recomputed = computeEntryHash(
      entry.seq,
      entry.timestampMs,
      entry.eventType,
      entry.actor,
      entry.payload === undefined ? {} : entry.payload,
      entry.prevHash
    );

    if (typeof entry.entryHash !== "string" || !/^[0-9a-f]{64}$/i.test(entry.entryHash)) {
      errors.push(`Invalid entryHash format at seq ${i}`);
    } else {
      const a = Buffer.from(recomputed, "hex");
      const b = Buffer.from(entry.entryHash, "hex");
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        errors.push(`Entry digest tampered at seq ${i}`);
      }
    }

    if (hmacSecret !== undefined) {
      if (typeof entry.hmacTag !== "string" || !/^[0-9a-f]{64}$/i.test(entry.hmacTag)) {
        errors.push(`Missing or malformed hmacTag at seq ${i}`);
      } else {
        const expectedTag = computeEntryHmac(recomputed, hmacSecret);
        const a = Buffer.from(expectedTag, "hex");
        const b = Buffer.from(entry.hmacTag, "hex");
        if (a.length !== b.length || !timingSafeEqual(a, b)) {
          errors.push(`HMAC verification failed at seq ${i}`);
        }
      }
    }

    expectedPrevHash = typeof entry.entryHash === "string" ? entry.entryHash : expectedPrevHash;
  }

  if (expectedHeadHash !== undefined && expectedHeadHash !== expectedPrevHash) {
    errors.push(`Ledger head is ${expectedPrevHash}, expected ${expectedHeadHash}: entries are missing or were added`);
  }

  return {
    valid: errors.length === 0,
    checkedEntries: entries.length,
    headHash: entries.length === 0 ? GENESIS_HASH : expectedPrevHash,
    errors,
  };
}
