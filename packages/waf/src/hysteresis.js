                                   
                              
                                 
 

                                      
           
                      
 

                                      
                           
                      
                          
                            
 

                                        
                    
                             
                 
                          
                          
 

/**
 * Deterministic Hysteresis Engine to eliminate false transitions caused by edge CDN cache invalidation races.
 */
export class HysteresisTracker    {
          effectiveValue   ;
          pendingCandidate           = null;
  // 0 means that nothing is pending; `null` may itself be an observed value.
          streak = 0;
          transitionCount = 0;
          suppressedCount = 0;
                   config                  ;

  constructor(initialValue   , config                            = {}) {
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

         observe(observedValue   )                      {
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

         getEffective()    {
    return this.effectiveValue;
  }

         getState()                        {
    return {
      effectiveValue: this.effectiveValue,
      pendingCandidate: this.pendingCandidate,
      streak: this.streak,
      transitionCount: this.transitionCount,
      suppressedCount: this.suppressedCount,
    };
  }

         reset(value   )       {
    this.effectiveValue = value;
    this.pendingCandidate = null;
    this.streak = 0;
    this.transitionCount = 0;
    this.suppressedCount = 0;
  }
}
