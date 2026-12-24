export interface HysteresisConfig {
  restockConfirmTicks: number;
  outOfStockConfirmTicks: number;
}

export interface StateObservation<T> {
  value: T;
  timestampMs: number;
}

export interface HysteresisResult<T> {
  currentEffectiveValue: T;
  rawObservedValue: T;
  confirmedStreak: number;
  isFlapSuppressed: boolean;
}

export interface HysteresisSnapshot<T> {
  effectiveValue: T;
  pendingCandidate: T | null;
  streak: number;
  transitionCount: number;
  suppressedCount: number;
}

/**
 * Deterministic Hysteresis Engine to eliminate false transitions caused by edge CDN cache invalidation races.
 */
export class HysteresisTracker<T> {
  private effectiveValue: T;
  private pendingCandidate: T | null = null;
  // 0 means that nothing is pending; `null` may itself be an observed value.
  private streak = 0;
  private transitionCount = 0;
  private suppressedCount = 0;
  private readonly config: HysteresisConfig;

  constructor(initialValue: T, config: Partial<HysteresisConfig> = {}) {
    const restockConfirmTicks = config.restockConfirmTicks ?? 2;
    const outOfStockConfirmTicks = config.outOfStockConfirmTicks ?? 2;
    if (!Number.isInteger(restockConfirmTicks) || restockConfirmTicks < 1) {
      throw new Error("restockConfirmTicks must be an integer >= 1");
    }
    if (!Number.isInteger(outOfStockConfirmTicks) || outOfStockConfirmTicks < 1) {
      throw new Error("outOfStockConfirmTicks must be an integer >= 1");
    }
    this.effectiveValue = initialValue;
    this.config = {
      restockConfirmTicks,
      outOfStockConfirmTicks,
    };
  }

  public observe(observedValue: T): HysteresisResult<T> {
    if (Object.is(observedValue, this.effectiveValue)) {
      this.pendingCandidate = null;
      this.streak = 0;
      return {
        currentEffectiveValue: this.effectiveValue,
        rawObservedValue: observedValue,
        confirmedStreak: 0,
        isFlapSuppressed: false,
      };
    }

    if (this.streak > 0 && Object.is(this.pendingCandidate, observedValue)) {
      this.streak++;
    } else {
      this.pendingCandidate = observedValue;
      this.streak = 1;
    }

    const requiredTicks = observedValue ? this.config.restockConfirmTicks : this.config.outOfStockConfirmTicks;

    if (this.streak >= requiredTicks) {
      const confirmedStreak = this.streak;
      this.effectiveValue = observedValue;
      this.pendingCandidate = null;
      this.streak = 0;
      this.transitionCount++;
      return {
        currentEffectiveValue: this.effectiveValue,
        rawObservedValue: observedValue,
        confirmedStreak,
        isFlapSuppressed: false,
      };
    }

    this.suppressedCount++;
    return {
      currentEffectiveValue: this.effectiveValue,
      rawObservedValue: observedValue,
      confirmedStreak: this.streak,
      isFlapSuppressed: true,
    };
  }

  public getEffective(): T {
    return this.effectiveValue;
  }

  public getState(): HysteresisSnapshot<T> {
    return {
      effectiveValue: this.effectiveValue,
      pendingCandidate: this.pendingCandidate,
      streak: this.streak,
      transitionCount: this.transitionCount,
      suppressedCount: this.suppressedCount,
    };
  }

  public reset(value: T): void {
    this.effectiveValue = value;
    this.pendingCandidate = null;
    this.streak = 0;
    this.transitionCount = 0;
    this.suppressedCount = 0;
  }
}
