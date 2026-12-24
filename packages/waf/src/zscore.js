                               
                     
                     
                     
 

                                    
                
               
                 
                 
                     
                                       
                      
 

                                 
                     
                     
                     
                      
               
                 
 

/**
 * Deterministic rolling Z-score anomaly detector for edge traffic, latency, or pricing telemetry.
 * Evaluates each incoming sample against the preceding rolling window before admitting it.
 */
export class RollingZScoreMonitor {
                   config              ;
          window           = [];

  constructor(config                        = {}) {
    const windowSize = config.windowSize ?? 32;
    const zThreshold = config.zThreshold ?? 3.0;
    const minSamples = config.minSamples ?? 5;

    if (!Number.isInteger(windowSize) || windowSize < 2) {
      throw new Error("windowSize must be an integer >= 2");
    }
    if (!Number.isFinite(zThreshold) || zThreshold <= 0) {
      throw new Error("zThreshold must be a finite positive number");
    }
    if (!Number.isInteger(minSamples) || minSamples < 2 || minSamples > windowSize) {
      throw new Error("minSamples must be an integer between 2 and windowSize");
    }

    this.config = { windowSize, zThreshold, minSamples };
  }

         observe(value        )                    {
    if (!Number.isFinite(value)) {
      throw new Error(`RollingZScoreMonitor requires finite numeric input, received: ${value}`);
    }

    const priorCount = this.window.length;
    const { mean, stdDev } = this.computeStats(this.window);

    let zScore = 0;
    let isAnomaly = false;
    let direction                            = "NORMAL";

    if (priorCount >= this.config.minSamples) {
      if (stdDev === 0) {
        if (value !== mean) {
          zScore = value > mean ? Number.POSITIVE_INFINITY : Number.NEGATIVE_INFINITY;
          isAnomaly = true;
          direction = value > mean ? "HIGH" : "LOW";
        }
      } else {
        zScore = (value - mean) / stdDev;
        if (Math.abs(zScore) >= this.config.zThreshold) {
          isAnomaly = true;
          direction = zScore > 0 ? "HIGH" : "LOW";
        }
      }
    }

    // Admit observation into bounded window (quarantine extreme anomalies only if caller wishes;
    // by default we still slide the window cleanly after scoring).
    this.window.push(value);
    if (this.window.length > this.config.windowSize) {
      this.window.shift();
    }

    return {
      value,
      mean,
      stdDev,
      zScore: Number.isFinite(zScore) ? Number(zScore.toFixed(6)) : zScore,
      isAnomaly,
      direction,
      sampleCount: this.window.length,
    };
  }

         getSnapshot()                 {
    const { mean, stdDev } = this.computeStats(this.window);
    return {
      windowSize: this.config.windowSize,
      zThreshold: this.config.zThreshold,
      minSamples: this.config.minSamples,
      sampleCount: this.window.length,
      mean,
      stdDev,
    };
  }

         reset()       {
    this.window = [];
  }

          computeStats(samples          )                                   {
    if (samples.length === 0) {
      return { mean: 0, stdDev: 0 };
    }
    let mean = 0;
    let m2 = 0;
    for (let i = 0; i < samples.length; i++) {
      const x = samples[i];
      const delta = x - mean;
      mean += delta / (i + 1);
      const delta2 = x - mean;
      m2 += delta * delta2;
    }
    const variance = m2 / samples.length;
    // Not rounded: rounding made the deviation of small values zero and every sample an anomaly.
    return { mean, stdDev: Math.sqrt(Math.max(0, variance)) };
  }
}
