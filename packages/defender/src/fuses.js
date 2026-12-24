import { readdir, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";

                                                                                              

                                     
               
                    
                      
                   
                   
                            
                         
 

                                       
                      
                      
                       
                          
                                                                                       
                     
                                            
                                      
                       
 

/** Electron's fuse wire, version 1, in the order that `@electron/fuses` defines. */
export const CANONICAL_FUSES                                                                                                   = {
  runAsNode: {
    wireIndex: 0,
    description: "ELECTRON_RUN_AS_NODE turns the application into a plain Node.js",
    expected: false,
    critical: true,
  },
  enableCookieEncryption: {
    wireIndex: 1,
    description: "Cookies on disk are encrypted with a key from the operating system",
    expected: true,
    critical: false,
  },
  enableNodeOptionsEnvironmentVariable: {
    wireIndex: 2,
    description: "NODE_OPTIONS and NODE_EXTRA_CA_CERTS are honoured",
    expected: false,
    critical: true,
  },
  enableNodeCliInspectArguments: {
    wireIndex: 3,
    description: "--inspect and similar debugging flags are honoured",
    expected: false,
    critical: true,
  },
  enableEmbeddedAsarIntegrityValidation: {
    wireIndex: 4,
    description: "app.asar is checked against the hash built into the application",
    expected: true,
    critical: true,
  },
  onlyLoadAppFromAsar: {
    wireIndex: 5,
    description: "Application code is loaded from app.asar and nowhere else",
    expected: true,
    critical: true,
  },
  loadBrowserProcessSpecificV8Snapshot: {
    wireIndex: 6,
    description: "The browser process loads its own V8 snapshot file",
    expected: false,
    critical: false,
  },
  grantFileProtocolExtraPrivileges: {
    wireIndex: 7,
    description: "Pages from file:// get more rights than in a browser",
    expected: false,
    critical: false,
  },
  wasmTrapHandlers: {
    wireIndex: 8,
    description: "WebAssembly bounds checks use trap handlers",
    expected: true,
    critical: false,
  },
};

/** Marks the fuse wire in every Electron binary since version 12. */
const FUSE_SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
const SUPPORTED_WIRE_VERSION = 1;

/**
 * Builds a fuse wire for fixtures: sentinel, version, length, one state byte per fuse.
 * Every fuse has its recommended value unless overridden.
 */
export function buildFuseWirePayload(
  overrides                                   = {},
  version = SUPPORTED_WIRE_VERSION
)         {
  const states = Buffer.alloc(Object.keys(CANONICAL_FUSES).length);
  for (const [key, meta] of Object.entries(CANONICAL_FUSES)) {
    states[meta.wireIndex] = (overrides[key] ?? meta.expected) ? 0x31 : 0x30;
  }
  return Buffer.concat([FUSE_SENTINEL, Buffer.from([version & 0xff, states.length]), states]);
}

/**
 * On macOS the wire is in the framework, not in the small launcher of the bundle. An
 * application may have renamed "Electron Framework", so the others are searched as well.
 */
async function resolveFuseBinary(path        )                  {
  const bundle = /^(.*\.app)(?:\/Contents\/MacOS\/[^/]+)?$/i.exec(resolve(path))?.[1];
  if (!bundle) return path;
  const folder = join(bundle, "Contents", "Frameworks");
  const usual = join(folder, "Electron Framework.framework", "Electron Framework");
  if (await stat(usual).catch(() => null)) return usual;
  const names = (await readdir(folder).catch(() => [])).filter((n) => n.endsWith(".framework")).sort();
  for (const name of names) {
    const candidate = join(folder, name, name.slice(0, -".framework".length));
    const content = await readFile(candidate).catch(() => null);
    if (content?.includes(FUSE_SENTINEL)) return candidate;
  }
  return usual;
}

function decodeState(byte        )            {
  if (byte === 0x30) return "disabled";
  if (byte === 0x31) return "enabled";
  if (byte === 0x72) return "removed";
  if (byte === 0x90) return "inherit";
  return "unknown";
}

/**
 * Reads the Electron fuses of a binary or a macOS application bundle. Every wire in
 * the file has to pass, so one weak architecture fails a universal binary.
 */
export async function inspectElectronFuses(path        )                                {
  const binaryPath = await resolveFuseBinary(path);
  const violations           = [];
  const fuses                                     = {};

  let buffer        ;
  try {
    buffer = await readFile(binaryPath);
  } catch (err) {
    return {
      binaryPath,
      fusesFound: false,
      fuses: {},
      allSecurityCriticalPassing: false,
      violations: [`Unable to open binary: ${(err         ).message}`],
    };
  }

  const offsets           = [];
  for (let at = buffer.indexOf(FUSE_SENTINEL); at !== -1; at = buffer.indexOf(FUSE_SENTINEL, at + 1)) {
    offsets.push(at);
  }
  if (offsets.length === 0) {
    return {
      binaryPath,
      fusesFound: false,
      fuses: {},
      allSecurityCriticalPassing: false,
      violations: ["No Electron fuse wire in this file: not an Electron binary, or older than Electron 12"],
    };
  }

  offsets.forEach((offset, wire) => {
    const label = offsets.length > 1 ? ` (architecture ${wire + 1} of ${offsets.length})` : "";
    const header = offset + FUSE_SENTINEL.length;
    const version = buffer[header];
    const length = buffer[header + 1] ?? 0;
    if (version !== SUPPORTED_WIRE_VERSION) {
      violations.push(`Unsupported fuse wire version ${version ?? "missing"}${label}`);
      return;
    }

    for (const [key, meta] of Object.entries(CANONICAL_FUSES)) {
      const byte = meta.wireIndex < length ? buffer[header + 2 + meta.wireIndex] : undefined;
      const state = byte === undefined ? "absent" : decodeState(byte);
      const passed = state === "removed" || state === (meta.expected ? "enabled" : "disabled");
      const wanted = meta.expected ? "enabled" : "disabled";

      if (!passed && meta.critical) {
        violations.push(
          state === "absent"
            ? meta.wireIndex < length
              ? `Fuse wire truncated before critical fuse '${key}'${label}`
              : `Critical fuse '${key}' does not exist in this Electron version${label}`
            : `Fuse violation: '${key}' should be ${wanted} but is ${state}${label}`
        );
      }
      // Keep the first failing architecture, so that the summary never looks better than the file.
      const known = fuses[key];
      if (known && (passed || known.recommendation !== "As recommended")) continue;
      fuses[key] = {
        name: key,
        wireIndex: meta.wireIndex,
        description: meta.description,
        state,
        enabled: state === "enabled",
        securityCritical: meta.critical,
        recommendation: passed ? "As recommended" : `Should be ${wanted}`,
      };
    }
  });

  return {
    binaryPath,
    fusesFound: true,
    fuseVersion: buffer[offsets[0] + FUSE_SENTINEL.length],
    sentinelOffset: offsets[0],
    wireCount: offsets.length,
    fuses,
    allSecurityCriticalPassing: violations.length === 0,
    violations,
  };
}
