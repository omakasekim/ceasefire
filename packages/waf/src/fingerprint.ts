import { createHash } from "node:crypto";

const FNV_OFFSET_32 = 0x811c9dc5;
const FNV_PRIME_32 = 0x01000193;

const FNV_OFFSET_64 = 0xcbf29ce484222325n;
const FNV_PRIME_64 = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

const VOLATILE_OR_SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-amz-security-token",
  "date",
  "x-request-id",
  "x-correlation-id",
  "cf-ray",
  "cf-ray-id",
  "traceparent",
  "tracestate",
  "x-amzn-trace-id",
]);

export interface RequestFingerprintInput {
  method: string;
  path: string;
  headers: Record<string, string | undefined>;
  bodyDigest?: string;
}

export interface RequestFingerprint {
  fnv32: string;
  fnv64: string;
  sha256: string;
  canonicalHeaderKeys: string[];
  redactedHeaderCount: number;
}

/**
 * Deterministic 32-bit FNV-1a hash over UTF-8 bytes.
 */
export function fnv1a32(input: string): number {
  const bytes = Buffer.from(input, "utf-8");
  let hash = FNV_OFFSET_32;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i];
    hash = Math.imul(hash, FNV_PRIME_32) >>> 0;
  }
  return hash >>> 0;
}

/**
 * Deterministic 64-bit FNV-1a hash over UTF-8 bytes returned as 16-char lowercase hex.
 */
export function fnv1a64(input: string): string {
  const bytes = Buffer.from(input, "utf-8");
  let hash = FNV_OFFSET_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * FNV_PRIME_64) & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}

/**
 * Produces a zero-retention deterministic request fingerprint.
 * Sensitive and ephemeral headers (Authorization, Cookie, Date, trace IDs) are redacted
 * so raw credentials or PII never enter telemetry hashes.
 */
export function fingerprintRequest(input: RequestFingerprintInput): RequestFingerprint {
  const method = (input.method || "GET").trim().toUpperCase();
  const path = (input.path || "/").trim();

  const normalizedMap: Record<string, string> = Object.create(null);
  let redactedHeaderCount = 0;

  for (const [rawKey, rawVal] of Object.entries(input.headers ?? {})) {
    if (rawVal === undefined) continue;
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    if (VOLATILE_OR_SENSITIVE_HEADERS.has(key)) {
      redactedHeaderCount++;
      continue;
    }
    normalizedMap[key] = rawVal.trim().replace(/\s+/g, " ").toLowerCase();
  }

  const canonicalHeaderKeys = Object.keys(normalizedMap).sort();
  const headerLines = canonicalHeaderKeys.map((k) => `${k}:${normalizedMap[k]}`).join("\n");
  const canonicalPayload = `${method}\n${path}\n${headerLines}\n${input.bodyDigest ?? ""}`;

  const h32 = fnv1a32(canonicalPayload).toString(16).padStart(8, "0");
  const h64 = fnv1a64(canonicalPayload);
  const sha256 = createHash("sha256").update(canonicalPayload).digest("hex");

  return {
    fnv32: h32,
    fnv64: h64,
    sha256,
    canonicalHeaderKeys,
    redactedHeaderCount,
  };
}
