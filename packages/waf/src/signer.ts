import { createHmac, timingSafeEqual } from "node:crypto";

export interface SignedEnvelope<T> {
  envelopeId: string;
  timestampIso: string;
  payload: T;
}

export interface KeyRotationVerificationResult {
  valid: boolean;
  matchedKeyIndex?: number;
  reason?: string;
}

const STRICT_UINT_RE = /^\d+$/;
const STRICT_SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

/**
 * Signs an outbound JSON payload using HMAC-SHA256.
 */
export function signEnvelope(
  payload: string,
  secret: string,
  timestampMs = Date.now()
): { signatureHeader: string; timestampMs: number } {
  if (!secret) {
    throw new Error("HMAC signing secret must be non-empty");
  }
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new Error("Signature timestampMs must be a non-negative finite number");
  }
  const ts = Math.trunc(timestampMs);
  const hmac = createHmac("sha256", secret);
  hmac.update(`${ts}.${payload}`);
  const digest = hmac.digest("hex");
  return {
    signatureHeader: `t=${ts},v1=${digest}`,
    timestampMs: ts,
  };
}

/**
 * Verifies an inbound signature header in constant time with replay window tolerance.
 */
export function verifySignature(
  payload: string,
  signatureHeader: string,
  secret: string,
  toleranceSec = 300,
  nowMs = Date.now()
): { valid: boolean; reason?: string } {
  if (!secret) {
    return { valid: false, reason: "Missing verification secret" };
  }
  if (!Number.isFinite(toleranceSec) || toleranceSec < 0) {
    return { valid: false, reason: "Invalid replay tolerance window" };
  }
  if (typeof signatureHeader !== "string" || signatureHeader.length === 0) {
    return { valid: false, reason: "Malformed signature header format" };
  }

  const parts = signatureHeader.split(",");
  let tPart: string | undefined;
  let v1Part: string | undefined;

  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim();
    const v = part.slice(eqIdx + 1).trim();
    if (k === "t") tPart = v;
    if (k === "v1") v1Part = v;
  }

  if (!tPart || !v1Part) {
    return { valid: false, reason: "Malformed signature header format" };
  }

  if (!STRICT_UINT_RE.test(tPart)) {
    return { valid: false, reason: "Invalid timestamp in signature header" };
  }

  const timestampMs = Number(tPart);
  if (!Number.isSafeInteger(timestampMs)) {
    return { valid: false, reason: "Invalid timestamp in signature header" };
  }

  if (!(Math.abs(nowMs - timestampMs) <= toleranceSec * 1000)) {
    return { valid: false, reason: "Signature timestamp outside replay tolerance window" };
  }

  if (!STRICT_SHA256_HEX_RE.test(v1Part)) {
    return { valid: false, reason: "Malformed hex digest in signature header" };
  }

  const expectedHmac = createHmac("sha256", secret).update(`${timestampMs}.${payload}`).digest("hex");

  const expectedBuffer = Buffer.from(expectedHmac, "hex");
  const providedBuffer = Buffer.from(v1Part, "hex");

  if (expectedBuffer.length !== providedBuffer.length) {
    return { valid: false, reason: "Digest length mismatch" };
  }

  const matches = timingSafeEqual(expectedBuffer, providedBuffer);
  return {
    valid: matches,
    reason: matches ? undefined : "HMAC cryptographic signature mismatch",
  };
}

/**
 * Verifies a signature against an ordered ring of secrets (supporting zero-downtime key rotation).
 * Evaluates all valid candidate keys without short-circuiting on digest mismatches.
 */
export function verifySignatureWithKeys(
  payload: string,
  signatureHeader: string,
  secrets: string[],
  toleranceSec = 300,
  nowMs = Date.now()
): KeyRotationVerificationResult {
  if (!Array.isArray(secrets) || secrets.length === 0) {
    return { valid: false, reason: "No verification keys supplied" };
  }

  let matchedIndex = -1;
  let lastReason = "HMAC cryptographic signature mismatch";

  for (let i = 0; i < secrets.length; i++) {
    const res = verifySignature(payload, signatureHeader, secrets[i], toleranceSec, nowMs);
    if (res.valid && matchedIndex === -1) {
      matchedIndex = i;
    } else if (!res.valid && res.reason) {
      lastReason = res.reason;
    }
  }

  if (matchedIndex !== -1) {
    return { valid: true, matchedKeyIndex: matchedIndex };
  }
  return { valid: false, reason: lastReason };
}
