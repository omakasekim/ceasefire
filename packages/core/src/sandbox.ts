import { realpathSync, existsSync } from "node:fs";
import { dirname, resolve, relative, isAbsolute } from "node:path";

export interface SandboxPolicy {
  allowedRoots: string[];
  allowOutboundNetwork: boolean;
  maxMemoryBytes: number;
  allowedEgressHosts?: string[];
  blockPrivateEgress?: boolean;
  strictRoots?: boolean;
}

const DANGEROUS_ENV_KEYS = new Set([
  "ELECTRON_RUN_AS_NODE",
  "ELECTRON_NO_ASAR",
  "NODE_OPTIONS",
  "NODE_EXTRA_CA_CERTS",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
]);

/**
 * Checks whether a hostname or IP literal resolves to loopback, private RFC1918,
 * link-local / cloud metadata (169.254.0.0/16), unspecified, or obfuscated numeric IPv4.
 */
export function isPrivateOrReservedHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "0.0.0.0" ||
    host === "::" ||
    host === "::1" ||
    host === "metadata.google.internal"
  ) {
    return true;
  }

  // IPv6 private / link-local / IPv4-mapped ranges
  if (host.includes(":")) {
    const v4Mapped = host.match(/^::ffff:([0-9.]+)$/);
    if (v4Mapped) {
      return isPrivateIPv4(v4Mapped[1]);
    }
    const firstHextet = parseInt(host.split(":")[0] || "0", 16);
    if (Number.isFinite(firstHextet)) {
      // fc00::/7 (Unique Local) and fe80::/10 (Link-Local)
      if ((firstHextet & 0xfe00) === 0xfc00) return true;
      if ((firstHextet & 0xffc0) === 0xfe80) return true;
    }
    return false;
  }

  // Single integer IPv4 obfuscation (e.g. 2130706433 = 127.0.0.1) or hex 0x7f000001
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    const num = Number(host);
    if (!Number.isFinite(num) || num < 0 || num > 0xffffffff) return true;
    const ip = [
      (num >>> 24) & 0xff,
      (num >>> 16) & 0xff,
      (num >>> 8) & 0xff,
      num & 0xff,
    ].join(".");
    return isPrivateIPv4(ip);
  }

  // Dotted IPv4 (including octal/hex octet obfuscations such as 0177.0.0.1)
  const parts = host.split(".");
  if (parts.length === 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const octets = parts.map((p) => {
      if (p.startsWith("0x")) return parseInt(p, 16);
      if (p.length > 1 && p.startsWith("0")) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    if (octets.some((o) => !Number.isFinite(o) || o < 0 || o > 255)) return true;
    return isPrivateIPv4(octets.join("."));
  }

  return false;
}

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (IMDS / link-local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  return false;
}

function containsUnsafeControlChars(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code === 0 || code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function resolveDeepestExistingRealPath(targetPath: string): string {
  const abs = resolve(targetPath);
  const trailing: string[] = [];
  let current = abs;

  while (!existsSync(current)) {
    const parent = dirname(current);
    if (parent === current) {
      return abs;
    }
    const base = relative(parent, current);
    trailing.unshift(base);
    current = parent;
  }

  const realBase = realpathSync(current);
  return trailing.length > 0 ? resolve(realBase, ...trailing) : realBase;
}

export class SandboxEnvironment {
  private policy: SandboxPolicy;

  constructor(policy: Partial<SandboxPolicy> = {}) {
    this.policy = {
      allowedRoots: (policy.allowedRoots ?? []).map((r) => resolve(r)),
      allowOutboundNetwork: policy.allowOutboundNetwork ?? false,
      maxMemoryBytes: policy.maxMemoryBytes ?? 512 * 1024 * 1024, // 512MB default
      allowedEgressHosts: policy.allowedEgressHosts
        ? policy.allowedEgressHosts.map((h) => h.trim().toLowerCase())
        : undefined,
      blockPrivateEgress: policy.blockPrivateEgress ?? true,
      strictRoots: policy.strictRoots ?? false,
    };
  }

  public validateFileSystemAccess(targetPath: string): void {
    if (!targetPath || containsUnsafeControlChars(targetPath)) {
      throw new Error(`Sandbox confinement violation: path contains NUL or control characters`);
    }

    const absTarget = resolve(targetPath);
    if (this.policy.allowedRoots.length === 0) {
      if (this.policy.strictRoots) {
        throw new Error(
          `Sandbox confinement violation: strictRoots enabled with no authorized roots (target: '${targetPath}')`
        );
      }
      return;
    }

    let allowed = false;
    for (const root of this.policy.allowedRoots) {
      const rel = relative(root, absTarget);
      if (!rel.startsWith("..") && !isAbsolute(rel)) {
        allowed = true;
        break;
      }
    }

    if (!allowed) {
      throw new Error(
        `Sandbox confinement violation: '${targetPath}' is outside authorized sandboxes [${this.policy.allowedRoots.join(", ")}]`
      );
    }
  }

  /**
   * Resolves symlinks along the path and verifies the canonical filesystem location
   * remains confined within authorized sandbox roots.
   */
  public validateRealPath(targetPath: string): string {
    this.validateFileSystemAccess(targetPath);
    const realTarget = resolveDeepestExistingRealPath(targetPath);

    if (this.policy.allowedRoots.length > 0) {
      let allowed = false;
      for (const root of this.policy.allowedRoots) {
        const realRoot = existsSync(root) ? realpathSync(root) : root;
        const rel = relative(realRoot, realTarget);
        if (!rel.startsWith("..") && !isAbsolute(rel)) {
          allowed = true;
          break;
        }
      }
      if (!allowed) {
        throw new Error(
          `Sandbox symlink escape violation: '${targetPath}' resolves to '${realTarget}' outside authorized roots`
        );
      }
    }

    return realTarget;
  }

  public validateNetworkEgress(destinationHost: string): void {
    if (!destinationHost || containsUnsafeControlChars(destinationHost)) {
      throw new Error("Sandbox network violation: malformed destination host");
    }
    if (!this.policy.allowOutboundNetwork) {
      throw new Error(
        `Sandbox network violation: outbound network prohibited (target: '${destinationHost}')`
      );
    }

    const normalized = destinationHost.trim().toLowerCase();
    if (this.policy.blockPrivateEgress && isPrivateOrReservedHost(normalized)) {
      throw new Error(
        `Sandbox network violation: egress to private or reserved host '${destinationHost}' is blocked`
      );
    }

    if (this.policy.allowedEgressHosts && this.policy.allowedEgressHosts.length > 0) {
      const matched = this.policy.allowedEgressHosts.some((allowed) => {
        if (allowed.startsWith("*.")) {
          const suffix = allowed.slice(1);
          return normalized.endsWith(suffix) && normalized.length > suffix.length;
        }
        return normalized === allowed;
      });
      if (!matched) {
        throw new Error(
          `Sandbox network violation: host '${destinationHost}' is not in allowedEgressHosts`
        );
      }
    }
  }

  public assertMemoryBudget(requestedBytes: number): void {
    if (!Number.isFinite(requestedBytes) || requestedBytes < 0) {
      throw new Error(`Sandbox memory violation: invalid allocation size ${requestedBytes}`);
    }
    if (requestedBytes > this.policy.maxMemoryBytes) {
      throw new Error(
        `Sandbox memory violation: ${requestedBytes} bytes exceeds maxMemoryBytes (${this.policy.maxMemoryBytes})`
      );
    }
  }

  /**
   * Strips hazardous runtime/loader environment variables before spawning child sandboxes.
   */
  public sanitizeEnvironment(
    env: Record<string, string | undefined>,
    allowedKeys?: string[]
  ): Record<string, string> {
    const allowSet = allowedKeys ? new Set(allowedKeys) : null;
    const sanitized: Record<string, string> = {};
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) continue;
      if (DANGEROUS_ENV_KEYS.has(key.toUpperCase())) continue;
      if (allowSet && !allowSet.has(key)) continue;
      if (containsUnsafeControlChars(key) || value.includes("\0")) continue;
      sanitized[key] = value;
    }
    return sanitized;
  }

  public getPolicy(): SandboxPolicy {
    return {
      ...this.policy,
      allowedRoots: [...this.policy.allowedRoots],
      allowedEgressHosts: this.policy.allowedEgressHosts
        ? [...this.policy.allowedEgressHosts]
        : undefined,
    };
  }
}
