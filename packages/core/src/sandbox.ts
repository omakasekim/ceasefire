import { realpathSync, lstatSync, readlinkSync } from "node:fs";
import { dirname, join, parse, resolve, relative, isAbsolute, sep } from "node:path";
import { domainToASCII } from "node:url";

export interface SandboxPolicy {
  allowedRoots: string[];
  allowOutboundNetwork: boolean;
  maxMemoryBytes: number;
  allowedEgressHosts?: string[];
  blockPrivateEgress?: boolean;
  strictRoots?: boolean;
}

/** Variables that make a loader, a shell or an interpreter run or trust something else. */
const DANGEROUS_ENV_KEYS = new Set([
  "ELECTRON_RUN_AS_NODE",
  "ELECTRON_NO_ASAR",
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_EXTRA_CA_CERTS",
  "NODE_TLS_REJECT_UNAUTHORIZED",
  "NODE_REPL_EXTERNAL_MODULE",
  "BASH_ENV",
  "ENV",
  "SHELLOPTS",
  "PS4",
  "PYTHONPATH",
  "PYTHONHOME",
  "PYTHONSTARTUP",
  "PYTHONUSERBASE",
  "PERL5LIB",
  "PERLLIB",
  "PERL5OPT",
  "RUBYLIB",
  "RUBYOPT",
  "JAVA_TOOL_OPTIONS",
  "JDK_JAVA_OPTIONS",
  "_JAVA_OPTIONS",
  "GCONV_PATH",
]);
const DANGEROUS_ENV_PREFIXES = ["LD_", "DYLD_", "BASH_FUNC_"];

/** Characters that end or split the host in a URL: "127.0.0.1/" and "x@127.0.0.1" are not names. */
const NOT_IN_A_HOST = /[\s#/<>?@\\^|]/;

/**
 * Checks whether a hostname or IP literal resolves to loopback, private RFC1918,
 * link-local / cloud metadata (169.254.0.0/16), unspecified, multicast or other
 * reserved space. Understands obfuscated IPv4 (integer, hex, octal and inet_aton short
 * forms such as 127.1), trailing-dot FQDNs, and IPv6 in any spelling, including
 * IPv4-mapped (::ffff:7f00:1, as WHATWG URL normalizes it), IPv4-compatible, NAT64,
 * 6to4 and Teredo addresses. Unparseable IPv6 literals and text that is not a host fail closed.
 */
export function isPrivateOrReservedHost(rawHost: string): boolean {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  // DNS treats "localhost." and "localhost" as the same name
  host = host.replace(/\.+$/, "");
  if (!host || NOT_IN_A_HOST.test(host)) return true;

  if (host === "localhost" || host.endsWith(".localhost") || host === "metadata.google.internal") {
    return true;
  }

  if (host.includes(":")) {
    const hextets = parseIPv6(host.replace(/%.*$/, ""));
    return hextets === null ? true : isReservedIPv6(hextets);
  }

  if (host.includes("%")) return true; // a URL parser would decode "127%2e0.0.1"

  // Connecting turns full-width digits and ideographic dots into ordinary ones first.
  const ascii = /^[\x21-\x7e]+$/.test(host) ? host : domainToASCII(host).replace(/\.+$/, "");
  if (!ascii) return true;
  if (ascii !== host) return isPrivateOrReservedHost(ascii);

  const v4 = parseIPv4Loose(host);
  if (v4 === undefined) return false; // ordinary DNS name
  if (v4 === null) return true; // numeric-looking but out of range: fail closed
  return isReservedIPv4(v4);
}

/**
 * inet_aton-style IPv4 parsing: 1-4 dot-separated parts in decimal, octal (leading 0)
 * or hex (0x); the last part fills the remaining bytes. Returns undefined when the host
 * is not numeric at all, null when it is numeric but invalid.
 */
function parseIPv4Loose(host: string): number | null | undefined {
  const parts = host.split(".");
  if (parts.length > 4 || !parts.every((p) => /^(0x[0-9a-f]*|\d+)$/i.test(p))) return undefined;
  const nums = parts.map((p) => {
    if (/^0x/i.test(p)) return p.length === 2 ? 0 : parseInt(p.slice(2), 16);
    if (p.length > 1 && p.startsWith("0")) return /^[0-7]+$/.test(p) ? parseInt(p, 8) : NaN;
    return parseInt(p, 10);
  });
  if (nums.some((n) => !Number.isFinite(n) || n < 0)) return null;
  const last = nums[nums.length - 1];
  const head = nums.slice(0, -1);
  if (head.some((n) => n > 255)) return null;
  if (last >= 2 ** (8 * (5 - nums.length))) return null;
  let value = 0;
  head.forEach((n, i) => {
    value += n * 2 ** (8 * (3 - i));
  });
  return value + last;
}

function isReservedIPv4(ip: number): boolean {
  const a = Math.floor(ip / 2 ** 24) & 0xff;
  const b = Math.floor(ip / 2 ** 16) & 0xff;
  const c = Math.floor(ip / 2 ** 8) & 0xff;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (IMDS / link-local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (documentation)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (documentation)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (documentation)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
  return false;
}

/** Parses an IPv6 literal (with optional embedded dotted IPv4 tail) into 8 hextets. */
function parseIPv6(host: string): number[] | null {
  let text = host;
  let tail: number[] = [];
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (dotted) {
    const octets = dotted[2].split(".").map(Number);
    if (octets.some((o) => o > 255)) return null;
    tail = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    text = dotted[1].endsWith("::") ? dotted[1] : dotted[1].slice(0, -1);
  }
  const toHextets = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const needed = 8 - tail.length;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  if (halves.length === 2) {
    const left = toHextets(halves[0]);
    const right = toHextets(halves[1]);
    if (!left || !right || left.length + right.length > needed - 1) return null;
    return [...left, ...new Array<number>(needed - left.length - right.length).fill(0), ...right, ...tail];
  }
  const all = toHextets(text);
  if (!all || all.length !== needed) return null;
  return [...all, ...tail];
}

function isReservedIPv6(h: number[]): boolean {
  const embeddedV4 = (hi: number, lo: number) => hi * 65536 + lo;
  const zeroPrefix = (n: number) => h.slice(0, n).every((x) => x === 0);
  if (zeroPrefix(8)) return true; // :: unspecified
  if (zeroPrefix(7) && h[7] === 1) return true; // ::1 loopback
  if (zeroPrefix(5) && h[5] === 0xffff) return isReservedIPv4(embeddedV4(h[6], h[7])); // ::ffff:0:0/96 mapped
  if (zeroPrefix(4) && h[4] === 0xffff && h[5] === 0) return isReservedIPv4(embeddedV4(h[6], h[7])); // ::ffff:0:0:0/96 translated
  if (zeroPrefix(6)) return isReservedIPv4(embeddedV4(h[6], h[7])); // ::/96 IPv4-compatible (deprecated)
  if (h[0] === 0x64 && h[1] === 0xff9b && h.slice(2, 6).every((x) => x === 0)) {
    return isReservedIPv4(embeddedV4(h[6], h[7])); // 64:ff9b::/96 NAT64
  }
  if (h[0] === 0x2002) return isReservedIPv4(embeddedV4(h[1], h[2])); // 2002::/16 6to4
  if (h[0] === 0x2001 && h[1] < 0x200) return true; // 2001::/23 Teredo and other protocol assignments
  if (h[0] === 0x64 && h[1] === 0xff9b && h[2] === 1) return true; // 64:ff9b:1::/48 local NAT64
  if (h[0] === 0x100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true; // 100::/64 discard
  if (h[0] === 0x2001 && h[1] === 0xdb8) return true; // 2001:db8::/32 documentation
  if (h[0] === 0x3fff && h[1] < 0x1000) return true; // 3fff::/20 documentation
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((h[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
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

/** True when `rel` (from path.relative) points outside its base: "..", "../x" or another drive. */
function escapesBase(rel: string): boolean {
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

const MAX_SYMLINK_HOPS = 40;

/**
 * Canonical location that a write to `targetPath` would land in. Walks the path the way the
 * operating system does: each link is followed where it stands, also a dangling one, and ".."
 * after a link leaves the folder that the link leads to. Resolving "link/../x" as text, or a
 * link's relative target from another name of its folder, gives a different place. Missing
 * parts are appended as they are. Loops fail closed.
 */
function resolveLandingPath(targetPath: string): string {
  // Windows drops ".." from the text of a path before it looks at any link.
  const path = process.platform === "win32" ? resolve(targetPath) : targetPath;
  const split = (text: string): string[] => text.split(sep).reverse();
  const root = parse(path).root;
  const pending = split(path.slice(root.length));
  let current = root ? resolve(root) : realpathSync(".");
  let hops = 0;

  while (pending.length > 0) {
    const name = pending.pop();
    if (!name || name === ".") continue;
    if (name === "..") {
      current = dirname(current);
      continue;
    }
    const next = join(current, name);
    const link = readLink(next);
    if (link === undefined) {
      current = next;
      continue;
    }
    if (++hops > MAX_SYMLINK_HOPS) {
      throw new Error(`Sandbox symlink escape violation: too many symlink hops resolving '${targetPath}'`);
    }
    const linkRoot = parse(link).root;
    if (linkRoot) current = resolve(linkRoot);
    pending.push(...split(link.slice(linkRoot.length)));
  }
  return current;
}

/** The target of a symlink, or undefined for anything else, also for a path that does not exist. */
function readLink(path: string): string | undefined {
  try {
    return lstatSync(path).isSymbolicLink() ? readlinkSync(path) : undefined;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return undefined;
    throw new Error(`Sandbox confinement violation: cannot resolve '${path}' (${code})`);
  }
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
      if (!escapesBase(rel)) {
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
    const realTarget = resolveLandingPath(targetPath);

    if (this.policy.allowedRoots.length > 0) {
      let allowed = false;
      for (const root of this.policy.allowedRoots) {
        const rel = relative(resolveLandingPath(root), realTarget);
        if (!escapesBase(rel)) {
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
    if (
      !destinationHost ||
      containsUnsafeControlChars(destinationHost) ||
      NOT_IN_A_HOST.test(destinationHost.trim())
    ) {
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
      const upper = key.toUpperCase();
      if (DANGEROUS_ENV_KEYS.has(upper) || DANGEROUS_ENV_PREFIXES.some((p) => upper.startsWith(p))) continue;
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
