import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { HysteresisTracker, RollingZScoreMonitor, detectChallenge, signEnvelope, verifySignature } from "../src/index.js";

describe("Challenge detection", () => {
  it("does not call an ordinary page a challenge", () => {
    for (const [headers, body] of [
      [{ server: "cloudflare" }, "<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>"],
      [{}, "<form><div class='cf-turnstile'></div></form>"],
      [{ "x-datadome": "protected" }, "<h1>Shop</h1>"],
      [{}, "<article>DataDome and PerimeterX compared</article>"],
    ]) {
      const result = detectChallenge(200, headers, body, 0);
      assert.deepEqual([result.isChallengeInterstitial, result.isBlocked], [false, false], body);
      assert.equal(detectChallenge(403, headers, body, 0).isBlocked, true);
    }
    assert.equal(detectChallenge(200, {}, "window.__cf_chl_opt={}", 0).isChallengeInterstitial, true);
  });

  it("reads Retry-After only in the two forms of the HTTP standard", () => {
    const retry = (value) => detectChallenge(429, { "retry-after": value }, "", 0).retryAfterSec;
    assert.equal(retry("120"), 120);
    assert.equal(retry("Thu, 01 Jan 1970 00:01:00 GMT"), 60);
    assert.equal(retry("1.5"), undefined);
    assert.equal(retry("-5"), undefined);
  });
});

describe("Monitors and signatures", () => {
  it("scores small values without rounding them away", () => {
    const monitor = new RollingZScoreMonitor({ windowSize: 10, minSamples: 5 });
    for (const x of [1, 2, 3, 2, 1, 3]) monitor.observe(x * 1e-8);
    const next = monitor.observe(2e-8);
    assert.equal(next.isAnomaly, false);
    assert.ok(next.stdDev > 0);
  });

  it("asks for all confirmations when the observed value is null", () => {
    const tracker = new HysteresisTracker("a", { outOfStockConfirmTicks: 2 });
    tracker.observe("b");
    tracker.observe("b");
    assert.equal(tracker.getEffective(), "b");
    assert.equal(tracker.observe(null).isFlapSuppressed, true);
    assert.equal(tracker.observe(null).currentEffectiveValue, null);
  });

  it("rejects a signature when the current time is not a number", () => {
    const { signatureHeader } = signEnvelope("x", "k", 1);
    assert.equal(verifySignature("x", signatureHeader, "k", 300, Number.NaN).valid, false);
  });
});
