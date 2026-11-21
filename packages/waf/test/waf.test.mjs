import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  HysteresisTracker,
  RollingZScoreMonitor,
  detectChallenge,
  fingerprintRequest,
  fnv1a32,
  fnv1a64,
  signEnvelope,
  verifySignature,
  verifySignatureWithKeys,
} from "../src/index.js";

describe("@ceasefire/waf: Deterministic Challenge DFA, Hysteresis, Z-Score, FNV-1a, and HMAC", () => {
  it("detects Cloudflare, DataDome, PerimeterX, Akamai, AWS WAF, and HTTP-date Retry-After", () => {
    const fixedNow = Date.parse("2026-11-21T10:00:00Z");

    const cf = detectChallenge(
      403,
      {
        server: "cloudflare",
        "cf-mitigated": "challenge",
        "cf-ray": "8a1b2c3d-ICN",
        "retry-after": "Sat, 21 Nov 2026 10:01:30 GMT",
      },
      "<html><script src='/cdn-cgi/challenge-platform/h/b/orchestrate'></script></html>",
      fixedNow
    );
    assert.equal(cf.vendor, "cloudflare");
    assert.equal(cf.isBlocked, true);
    assert.equal(cf.isChallengeInterstitial, true);
    assert.equal(cf.retryAfterSec, 90);
    assert.equal(cf.rayId, "8a1b2c3d-icn");
    assert.ok((cf.confidence ?? 0) >= 85);
    assert.match(cf.evidenceHash ?? "", /^[0-9a-f]{16}$/);

    const dd = detectChallenge(403, { "x-datadome": "protected" }, "captcha-delivery.com", fixedNow);
    assert.equal(dd.vendor, "datadome");
    assert.equal(dd.isBlocked, true);

    const px = detectChallenge(403, { "x-px-block": "1" }, "<div id='_pxCaptcha'></div>", fixedNow);
    assert.equal(px.vendor, "perimeterx");

    const ak = detectChallenge(429, { "x-akamai-transformed": "9 - 0 pmb=mRUM,2", "retry-after": "45" }, "", fixedNow);
    assert.equal(ak.vendor, "akamai");
    assert.equal(ak.retryAfterSec, 45);

    const aws = detectChallenge(202, { "x-amzn-waf-action": "challenge" }, "<script>AwsWafIntegration</script>", fixedNow);
    assert.equal(aws.vendor, "aws-waf");
    assert.equal(aws.isChallengeInterstitial, true);

    const clean = detectChallenge(200, { server: "nginx" }, "<html>hello</html>", fixedNow);
    assert.equal(clean.vendor, "none");
    assert.equal(clean.isBlocked, false);
  });

  it("resists prototype-polluting headers and giant body payloads deterministically", () => {
    const hostileHeaders = JSON.parse('{"__proto__":"polluted","constructor":"bad","server":"nginx"}');
    const hugeBody = "A".repeat(400_000) + "__cf_chl_opt";
    const res = detectChallenge(200, hostileHeaders, hugeBody);
    // Token past MAX_SCAN_BODY_CHARS is bounded out to protect CPU/memory
    assert.equal(res.vendor, "none");
    assert.equal(({}).polluted, undefined);
  });

  it("enforces asymmetric hysteresis transitions, tracks counts, and resets cleanly", () => {
    const tracker = new HysteresisTracker(false, { restockConfirmTicks: 3, outOfStockConfirmTicks: 2 });
    assert.equal(tracker.observe(true).isFlapSuppressed, true);
    assert.equal(tracker.observe(true).isFlapSuppressed, true);
    assert.equal(tracker.observe(true).currentEffectiveValue, true);
    assert.equal(tracker.getState().transitionCount, 1);
    assert.equal(tracker.getState().suppressedCount, 2);

    assert.equal(tracker.observe(false).isFlapSuppressed, true);
    assert.equal(tracker.observe(false).currentEffectiveValue, false);
    assert.equal(tracker.getState().transitionCount, 2);

    tracker.reset(false);
    assert.equal(tracker.getState().transitionCount, 0);
    assert.throws(() => new HysteresisTracker(false, { restockConfirmTicks: 0 }), />= 1/);
  });

  it("detects high and low spikes deterministically via RollingZScoreMonitor", () => {
    const monitor = new RollingZScoreMonitor({ windowSize: 10, zThreshold: 2.5, minSamples: 5 });
    const baseline = [100, 101, 99, 100.5, 99.5, 100.2];
    for (const val of baseline) {
      const obs = monitor.observe(val);
      assert.equal(obs.isAnomaly, false);
    }

    const spike = monitor.observe(150);
    assert.equal(spike.isAnomaly, true);
    assert.equal(spike.direction, "HIGH");
    assert.ok(spike.zScore > 2.5);

    // Constant baseline detects any non-equal deviation
    const flat = new RollingZScoreMonitor({ windowSize: 8, zThreshold: 3.0, minSamples: 4 });
    for (let i = 0; i < 4; i++) flat.observe(10);
    const drop = flat.observe(2);
    assert.equal(drop.isAnomaly, true);
    assert.equal(drop.direction, "LOW");

    assert.throws(() => monitor.observe(Number.NaN), /finite numeric/);
    assert.throws(() => monitor.observe(Number.POSITIVE_INFINITY), /finite numeric/);
  });

  it("matches canonical FNV-1a vectors and redacts sensitive headers in zero-retention fingerprints", () => {
    // Standard FNV-1a 32-bit and 64-bit reference test vectors
    assert.equal(fnv1a32(""), 0x811c9dc5);
    assert.equal(fnv1a32("a"), 0xe40c292c);
    assert.equal(fnv1a32("foobar"), 0xbf9cf968);

    assert.equal(fnv1a64(""), "cbf29ce484222325");
    assert.equal(fnv1a64("a"), "af63dc4c8601ec8c");
    assert.equal(fnv1a64("foobar"), "85944171f73967e8");

    const fp1 = fingerprintRequest({
      method: "get",
      path: "/v1/edge",
      headers: {
        "User-Agent": "Ceasefire/0.2",
        Accept: "application/json",
        Authorization: "Bearer super-secret-token-1",
        Cookie: "session=abc",
        "CF-Ray": "ray-111",
      },
    });
    const fp2 = fingerprintRequest({
      method: "GET",
      path: "/v1/edge",
      headers: {
        accept: "application/json",
        "user-agent": "ceasefire/0.2",
        Authorization: "Bearer completely-different-token-2",
        Date: "Sat, 21 Nov 2026 10:00:00 GMT",
      },
    });

    assert.equal(fp1.fnv64, fp2.fnv64);
    assert.equal(fp1.sha256, fp2.sha256);
    assert.equal(fp1.redactedHeaderCount, 3);
    assert.deepEqual(fp1.canonicalHeaderKeys, ["accept", "user-agent"]);
  });

  it("hardens HMAC verification against malformed timestamps/hex and supports key rotation", () => {
    const now = 1_700_000_000_000;
    const payload = '{"event":"edge.check","ok":true}';
    const { signatureHeader } = signEnvelope(payload, "key-old", now);

    assert.equal(verifySignature(payload, signatureHeader, "key-old", 300, now + 5_000).valid, true);
    assert.equal(verifySignature(payload, signatureHeader, "key-old", 300, now + 400_000).valid, false);
    assert.equal(verifySignature(payload + " ", signatureHeader, "key-old", 300, now).valid, false);

    // Trailing-junk timestamp and non-hex digest must be rejected
    assert.equal(verifySignature(payload, `t=${now}abc,v1=${"a".repeat(64)}`, "key-old", 300, now).valid, false);
    assert.equal(verifySignature(payload, `t=${now},v1=${"z".repeat(64)}`, "key-old", 300, now).valid, false);

    // Key rotation across multiple active secrets
    const rot = verifySignatureWithKeys(payload, signatureHeader, ["key-new", "key-old"], 300, now);
    assert.equal(rot.valid, true);
    assert.equal(rot.matchedKeyIndex, 1);

    const rotFail = verifySignatureWithKeys(payload, signatureHeader, ["key-a", "key-b"], 300, now);
    assert.equal(rotFail.valid, false);
  });
});
