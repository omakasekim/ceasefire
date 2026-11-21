import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const GENESIS_HASH = "0".repeat(64);

                            
                      
                   
                          
                       
                    
                   
                     
                     
                     
                      
             

                                   
              
                      
                            
                
                                   
                   
                    
                   
 

                                           
                 
                         
                   
                   
 

/**
 * Deterministic canonical JSON serializer with recursively sorted keys.
 * Guarantees byte-identical output across runtimes and operating systems.
 */
export function canonicalJson(value         )         {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const obj = value                           ;
  const keys = Object.keys(obj).sort();
  const pairs           = [];
  for (const key of keys) {
    const v = obj[key];
    if (v !== undefined) {
      pairs.push(`${JSON.stringify(key)}:${canonicalJson(v)}`);
    }
  }
  return "{" + pairs.join(",") + "}";
}

function computeEntryHash(
  seq        ,
  timestampMs        ,
  eventType                ,
  actor        ,
  payload                         ,
  prevHash        
)         {
  const preimage = canonicalJson({
    seq,
    timestampMs,
    eventType,
    actor,
    payload,
    prevHash,
  });
  return createHash("sha256").update(preimage).digest("hex");
}

function computeEntryHmac(entryHash        , secret        )         {
  return createHmac("sha256", secret).update(entryHash).digest("hex");
}

/**
 * Append-only, tamper-evident hash-chained audit ledger with optional HMAC-SHA256 authentication.
 */
export class AuditLedger {
          entries                     = [];
                   hmacSecret         ;

  constructor(hmacSecret         ) {
    this.hmacSecret = hmacSecret;
  }

         append(
    eventType                ,
    actor        ,
    payload                         ,
    timestampMs = Date.now()
  )                   {
    const seq = this.entries.length;
    const prevHash = seq === 0 ? GENESIS_HASH : this.entries[seq - 1].entryHash;
    const clonedPayload = JSON.parse(canonicalJson(payload))                           ;
    const entryHash = computeEntryHash(seq, timestampMs, eventType, actor, clonedPayload, prevHash);

    const entry                   = {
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
    return { ...entry, payload: JSON.parse(canonicalJson(entry.payload))                            };
  }

         getEntries()                     {
    return this.entries.map((e) => ({
      ...e,
      payload: JSON.parse(canonicalJson(e.payload))                           ,
    }));
  }

         getLatestHash()         {
    return this.entries.length === 0 ? GENESIS_HASH : this.entries[this.entries.length - 1].entryHash;
  }

         size()         {
    return this.entries.length;
  }

         verify(hmacSecret = this.hmacSecret)                           {
    return verifyLedger(this.entries, hmacSecret);
  }

         toJSON()         {
    return canonicalJson({
      genesisHash: GENESIS_HASH,
      headHash: this.getLatestHash(),
      entries: this.entries,
    });
  }
}

/**
 * Independently verifies a hash-chained audit ledger for continuity, digest integrity,
 * sequence monotonicity, and optional constant-time HMAC-SHA256 authenticity.
 */
export function verifyLedger(
  entries                    ,
  hmacSecret         
)                           {
  const errors           = [];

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
      entry.payload ?? {},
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

  return {
    valid: errors.length === 0,
    checkedEntries: entries.length,
    headHash: entries.length === 0 ? GENESIS_HASH : expectedPrevHash,
    errors,
  };
}
