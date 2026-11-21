import { readFile } from "node:fs/promises";

export interface ElectronFuseStatus {
  name: string;
  wireIndex: number;
  description: string;
  enabled: boolean;
  securityCritical: boolean;
  recommendation: string;
}

export interface FuseInspectionReport {
  binaryPath?: string;
  fusesFound: boolean;
  fuseVersion?: number;
  sentinelOffset?: number;
  fuses: Record<string, ElectronFuseStatus>;
  allSecurityCriticalPassing: boolean;
  violations: string[];
}

export const CANONICAL_FUSES: Record<string, { wireIndex: number; description: string; expected: boolean; critical: boolean }> = {
  runAsNode: {
    wireIndex: 0,
    description: "Disable ELECTRON_RUN_AS_NODE environment variable",
    expected: false,
    critical: true,
  },
  enableCookieEncryption: {
    wireIndex: 1,
    description: "Enable platform cookie store encryption",
    expected: true,
    critical: false,
  },
  onlyLoadAppFromAsar: {
    wireIndex: 2,
    description: "Ensure application code only loads from app.asar",
    expected: true,
    critical: true,
  },
  loadBrowserProcessSpecificCode: {
    wireIndex: 3,
    description: "Restrict node_main to browser process",
    expected: true,
    critical: false,
  },
  enableNodeCliInspectArguments: {
    wireIndex: 4,
    description: "Disable --inspect and --inspect-brk debugging flags in release",
    expected: false,
    critical: true,
  },
  enableEmbeddedAsarIntegrityValidation: {
    wireIndex: 5,
    description: "Validate SHA-256 header and block hashes on app.asar",
    expected: true,
    critical: true,
  },
  onlyLoadAppFromAsarStrict: {
    wireIndex: 6,
    description: "Strict isolation refusing non-asar fallback directories",
    expected: true,
    critical: true,
  },
};

const FUSE_SENTINELS = [
  Buffer.from("dL7nAb"), // Ceasefire canonical Electron fuse prefix
  Buffer.from("dL7pKGv"), // Standard upstream Electron fuse sentinel prefix
];

/**
 * Constructs a binary fuse wire buffer matching CANONICAL_FUSES for fixture generation and testing.
 * Defaults to the secure expected value for every canonical fuse unless overridden.
 */
export function buildFuseWirePayload(
  overrides: Partial<Record<string, boolean>> = {},
  version = 1
): Buffer {
  const sentinel = FUSE_SENTINELS[0];
  const maxIndex = Math.max(...Object.values(CANONICAL_FUSES).map((f) => f.wireIndex));
  const payload = Buffer.alloc(sentinel.length + 1 + maxIndex + 1, 0x30);
  sentinel.copy(payload, 0);
  payload[sentinel.length] = version & 0xff;

  for (const [key, meta] of Object.entries(CANONICAL_FUSES)) {
    const enabled = overrides[key] !== undefined ? Boolean(overrides[key]) : meta.expected;
    payload[sentinel.length + 1 + meta.wireIndex] = enabled ? 0x31 : 0x30;
  }

  return payload;
}

/**
 * Inspects a native binary or Mach-O executable for Electron fuse wire configurations.
 */
export async function inspectElectronFuses(binaryPath: string): Promise<FuseInspectionReport> {
  const violations: string[] = [];
  const fuses: Record<string, ElectronFuseStatus> = {};

  let buffer: Buffer;
  try {
    buffer = await readFile(binaryPath);
  } catch (err) {
    return {
      binaryPath,
      fusesFound: false,
      fuses: {},
      allSecurityCriticalPassing: false,
      violations: [`Unable to open binary: ${(err as Error).message}`],
    };
  }

  let sentinelIndex = -1;
  let matchedSentinel: Buffer = FUSE_SENTINELS[0];
  for (const sentinel of FUSE_SENTINELS) {
    const idx = buffer.indexOf(sentinel);
    if (idx !== -1) {
      sentinelIndex = idx;
      matchedSentinel = sentinel;
      break;
    }
  }

  if (sentinelIndex === -1) {
    // If sentinel isn't found, default all fuses to unconfigured (unsafe)
    for (const [key, meta] of Object.entries(CANONICAL_FUSES)) {
      fuses[key] = {
        name: key,
        wireIndex: meta.wireIndex,
        description: meta.description,
        enabled: false,
        securityCritical: meta.critical,
        recommendation: `Enable fuse in build tooling (current: unconfigured/absent)`,
      };
      if (meta.critical && meta.expected) {
        violations.push(`Critical fuse '${key}' is not active or fuse sentinel missing`);
      }
    }

    return {
      binaryPath,
      fusesFound: false,
      fuses,
      allSecurityCriticalPassing: false,
      violations,
    };
  }

  const versionOffset = sentinelIndex + matchedSentinel.length;
  const fuseVersion = versionOffset < buffer.length ? buffer[versionOffset] : undefined;
  let criticalPass = true;

  for (const [key, meta] of Object.entries(CANONICAL_FUSES)) {
    const byteOffset = versionOffset + 1 + meta.wireIndex;
    const isTruncated = byteOffset >= buffer.length;
    const wireValue = isTruncated ? 0x00 : buffer[byteOffset];
    const isEnabled = wireValue === 0x31 || wireValue === 0x01; // '1' or 0x01

    if (isTruncated) {
      if (meta.critical) {
        criticalPass = false;
        violations.push(`Fuse wire table truncated before critical fuse '${key}'`);
      }
      fuses[key] = {
        name: key,
        wireIndex: meta.wireIndex,
        description: meta.description,
        enabled: false,
        securityCritical: meta.critical,
        recommendation: "Fuse table truncated in binary; rebuild with full Electron fuse wire",
      };
      continue;
    }

    const passed = isEnabled === meta.expected;
    if (!passed && meta.critical) {
      criticalPass = false;
      violations.push(`Fuse violation: '${key}' expected ${meta.expected} but was ${isEnabled}`);
    }

    fuses[key] = {
      name: key,
      wireIndex: meta.wireIndex,
      description: meta.description,
      enabled: isEnabled,
      securityCritical: meta.critical,
      recommendation: passed ? "Optimal security configuration" : `Toggle fuse to ${meta.expected}`,
    };
  }

  return {
    binaryPath,
    fusesFound: true,
    fuseVersion,
    sentinelOffset: sentinelIndex,
    fuses,
    allSecurityCriticalPassing: criticalPass,
    violations,
  };
}
