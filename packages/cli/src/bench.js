import { performance } from "node:perf_hooks";
import { AuditLedger, CEASEFIRE_VERSION, GatekeeperMesh, verifyLedger } from "@ceasefire/core";
import { assertPathConfinement } from "@ceasefire/defender";
import {
  detectChallenge,
  HysteresisTracker,
  RollingZScoreMonitor,
  signEnvelope,
  verifySignature,
} from "@ceasefire/waf";

                                      
               
                     
                    
                    
                  
 

                                  
                  
                      
                   
                     
                                    
 

function measure(name        , iterations        , fn                     )                      {
  // Brief warmup
  const warmup = Math.min(50, Math.max(5, Math.floor(iterations / 20)));
  for (let i = 0; i < warmup; i++) {
    fn(i);
  }

  const start = performance.now();
  for (let i = 0; i < iterations; i++) {
    fn(i);
  }
  const elapsedMs = Math.max(0.001, performance.now() - start);
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  const usPerOp = Number(((elapsedMs * 1000) / iterations).toFixed(3));

  return {
    name,
    iterations,
    elapsedMs: Number(elapsedMs.toFixed(3)),
    opsPerSec,
    usPerOp,
  };
}

/**
 * Runs deterministic micro-benchmarks across Ceasefire core, WAF, and defender primitives.
 */
export function runBenchmarks(iterations = 2000)                  {
  if (!Number.isInteger(iterations) || iterations < 10) {
    throw new Error("iterations must be an integer >= 10");
  }

  const fixedNow = 1_700_000_000_000;
  const mesh = new GatekeeperMesh({ now: () => fixedNow, deterministicIds: true });
  mesh.registerGrant({
    resourcePattern: "edge/kv/*",
    privilege: "WRITE",
    expiresAtMs: fixedNow + 60_000,
    subject: "worker-a",
  });
  mesh.registerDenyRule({
    resourcePattern: "edge/kv/secrets/*",
    privilege: "READ",
    subject: "worker-a",
  });

  const tracker = new HysteresisTracker(false, { restockConfirmTicks: 2, outOfStockConfirmTicks: 2 });
  const zscore = new RollingZScoreMonitor({ windowSize: 32, zThreshold: 3.0, minSamples: 5 });
  const hmacSecret = "ceasefire-bench-secret-key-v020";
  const samplePayload = JSON.stringify({ event: "audit", seq: 42, status: "ok" });

  const benchmarks                        = [
    measure("core.gatekeeper.checkAccess", iterations, (i) => {
      const target = i % 2 === 0 ? "edge/kv/public/item" : "edge/kv/secrets/key";
      mesh.checkAccess(target, "READ", { subject: "worker-a", nowMs: fixedNow });
    }),
    measure("core.auditLedger.append", iterations, (i) => {
      const ledger = new AuditLedger(hmacSecret);
      ledger.append("CUSTOM", "bench", { i }, fixedNow + i);
      verifyLedger(ledger.getEntries(), hmacSecret);
    }),
    measure("waf.detectChallenge", iterations, (i) => {
      if (i % 2 === 0) {
        detectChallenge(
          403,
          { server: "cloudflare", "cf-mitigated": "challenge", "retry-after": "30" },
          "<html>__cf_chl_opt</html>",
          fixedNow
        );
      } else {
        detectChallenge(200, { server: "nginx" }, "<html>ok</html>", fixedNow);
      }
    }),
    measure("waf.hysteresis.observe", iterations, (i) => {
      tracker.observe(i % 3 === 0);
    }),
    measure("waf.zscore.observe", iterations, (i) => {
      zscore.observe(100 + (i % 7) * 0.5);
    }),
    measure("waf.hmac.signAndVerify", iterations, (i) => {
      const ts = fixedNow + i;
      const signed = signEnvelope(samplePayload, hmacSecret, ts);
      verifySignature(samplePayload, signed.signatureHeader, hmacSecret, 300, ts);
    }),
    measure("defender.assertPathConfinement", iterations, (i) => {
      assertPathConfinement(`app/modules/mod_${i % 64}.js`, "/tmp/ceasefire-bench-root");
    }),
  ];

  return {
    version: CEASEFIRE_VERSION,
    nodeVersion: process.version,
    platform: process.platform,
    iterations,
    benchmarks,
  };
}
