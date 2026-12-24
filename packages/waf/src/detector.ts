import { fnv1a64 } from "./fingerprint.js";

export type ChallengeVendor =
  | "cloudflare"
  | "perimeterx"
  | "datadome"
  | "akamai"
  | "aws-waf"
  | "generic-waf"
  | "none";

export interface ChallengeTelemetry {
  vendor: ChallengeVendor;
  isBlocked: boolean;
  isChallengeInterstitial: boolean;
  retryAfterSec?: number;
  rayId?: string;
  fingerprintEvidence: string[];
  confidence?: number;
  evidenceHash?: string;
}

const MAX_SCAN_BODY_CHARS = 262144; // 256 KiB bounded scan to defeat ReDoS/OOM payloads

/**
 * Deterministically analyzes HTTP response status, headers, and body tokens for anti-bot challenges.
 */
export function detectChallenge(
  statusCode: number,
  headers: Record<string, string | undefined>,
  bodyText?: string,
  nowMs = Date.now()
): ChallengeTelemetry {
  const normHeaders: Record<string, string> = Object.create(null);
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (typeof v === "string") {
      normHeaders[k.toLowerCase()] = v.toLowerCase();
    }
  }

  const evidence: string[] = [];
  const rawBody = typeof bodyText === "string" ? bodyText : "";
  const body = (rawBody.length > MAX_SCAN_BODY_CHARS ? rawBody.slice(0, MAX_SCAN_BODY_CHARS) : rawBody).toLowerCase();
  const retryAfterSec = parseRetryAfter(normHeaders["retry-after"], nowMs);

  // 1. Cloudflare Detection
  const cfMitigated = normHeaders["cf-mitigated"];
  const cfRay = normHeaders["cf-ray"] || normHeaders["cf-ray-id"];
  const server = normHeaders["server"] ?? "";
  const isCloudflareServer = server.includes("cloudflare");

  // Scripts and widgets of these vendors are also part of pages that load normally, so on
  // their own they mean a challenge only together with a status that refuses the request.
  const refused = [401, 403, 405, 429, 503].includes(statusCode);

  const cfChallenge = cfMitigated === "challenge" || body.includes("__cf_chl_opt");
  if (
    cfChallenge ||
    (refused &&
      (body.includes("cloudflare ray id:") ||
        body.includes("/cdn-cgi/challenge-platform/") ||
        body.includes("cf-turnstile")))
  ) {
    evidence.push("Cloudflare Turnstile / Challenge Interstitial detected");
    if (cfMitigated === "challenge") evidence.push("header:cf-mitigated=challenge");
    if (body.includes("__cf_chl_opt")) evidence.push("token:__cf_chl_opt");
    if (body.includes("/cdn-cgi/challenge-platform/")) evidence.push("token:challenge-platform");
    if (body.includes("cf-turnstile")) evidence.push("token:cf-turnstile");
    return finalize({
      vendor: "cloudflare",
      isBlocked: refused,
      isChallengeInterstitial: true,
      retryAfterSec,
      rayId: cfRay,
      fingerprintEvidence: evidence,
      confidence: Math.min(100, 75 + evidence.length * 10),
    });
  }

  // 2. DataDome Detection
  if (
    refused &&
    (normHeaders["x-datadome"] ||
      normHeaders["x-dd-b"] ||
      body.includes("captcha-delivery.com") ||
      body.includes("datadome"))
  ) {
    evidence.push("DataDome protection payload identified");
    if (normHeaders["x-datadome"]) evidence.push("header:x-datadome");
    if (body.includes("captcha-delivery.com")) evidence.push("token:captcha-delivery.com");
    return finalize({
      vendor: "datadome",
      isBlocked: refused,
      isChallengeInterstitial: true,
      retryAfterSec,
      fingerprintEvidence: evidence,
      confidence: Math.min(100, 75 + evidence.length * 10),
    });
  }

  // 3. PerimeterX Detection
  if (
    normHeaders["x-px-block"] ||
    (refused && (body.includes("_pxcaptcha") || body.includes("perimeterx") || body.includes("px-captcha")))
  ) {
    evidence.push("PerimeterX captcha challenge page identified");
    if (normHeaders["x-px-block"]) evidence.push("header:x-px-block");
    if (body.includes("_pxcaptcha")) evidence.push("token:_pxcaptcha");
    return finalize({
      vendor: "perimeterx",
      isBlocked: refused,
      isChallengeInterstitial: true,
      retryAfterSec,
      fingerprintEvidence: evidence,
      confidence: Math.min(100, 75 + evidence.length * 10),
    });
  }

  // 4. Akamai Detection
  if (
    (normHeaders["x-akamai-transformed"] || body.includes("_abck") || body.includes("akamai ghost")) &&
    (statusCode === 403 || statusCode === 429)
  ) {
    evidence.push("Akamai Ghost Bot Manager barrier identified");
    if (normHeaders["x-akamai-transformed"]) evidence.push("header:x-akamai-transformed");
    if (body.includes("_abck")) evidence.push("token:_abck");
    return finalize({
      vendor: "akamai",
      isBlocked: true,
      isChallengeInterstitial: true,
      retryAfterSec,
      fingerprintEvidence: evidence,
      confidence: Math.min(100, 75 + evidence.length * 10),
    });
  }

  // 5. AWS WAF Detection
  const awsWafAction = normHeaders["x-amzn-waf-action"];
  if (
    awsWafAction === "captcha" ||
    awsWafAction === "challenge" ||
    ((refused || statusCode === 202) && (body.includes("awswafintegration") || body.includes("aws-waf-token")))
  ) {
    evidence.push("AWS WAF managed challenge or captcha detected");
    if (awsWafAction) evidence.push(`header:x-amzn-waf-action=${awsWafAction}`);
    return finalize({
      vendor: "aws-waf",
      isBlocked: refused || statusCode === 202,
      isChallengeInterstitial: true,
      retryAfterSec,
      fingerprintEvidence: evidence,
      confidence: Math.min(100, 75 + evidence.length * 10),
    });
  }

  // 6. Generic HTTP 429 / 403
  if (statusCode === 429 || (statusCode === 403 && (isCloudflareServer || body.includes("access denied")))) {
    evidence.push("Generic WAF throttle or access prohibition");
    return finalize({
      vendor: isCloudflareServer ? "cloudflare" : "generic-waf",
      isBlocked: true,
      isChallengeInterstitial: false,
      retryAfterSec,
      rayId: cfRay,
      fingerprintEvidence: evidence,
      confidence: 65,
    });
  }

  return finalize({
    vendor: "none",
    isBlocked: false,
    isChallengeInterstitial: false,
    fingerprintEvidence: [],
    confidence: 0,
  });
}

function finalize(telemetry: ChallengeTelemetry): ChallengeTelemetry {
  const sortedEvidence = [...telemetry.fingerprintEvidence].sort();
  return {
    ...telemetry,
    evidenceHash: fnv1a64(`${telemetry.vendor}|${sortedEvidence.join("|")}`),
  };
}

function parseRetryAfter(headerValue: string | undefined, nowMs: number): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const parsed = parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
  }
  // Date.parse also reads "1.5" or "-5" as a year; an HTTP date begins with a weekday.
  const dateMs = /^[a-z]{3,9},? /.test(trimmed) ? Date.parse(trimmed) : Number.NaN;
  if (Number.isFinite(dateMs)) {
    const deltaSec = Math.ceil((dateMs - nowMs) / 1000);
    return Math.max(0, deltaSec);
  }
  return undefined;
}
