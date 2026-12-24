import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, resolve, relative, isAbsolute, posix, sep } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";

export interface AsarMemberManifest {
  path: string;
  size: number;
  sha256: string;
}

export interface SymlinkEntry {
  path: string;
  target: string;
}

export interface AsarExtractionResult {
  archivePath: string;
  destinationDir: string;
  totalFiles: number;
  totalBytes: number;
  manifest: AsarMemberManifest[];
  symlinks: SymlinkEntry[];
  archiveDigest: string;
  merkleRoot: string;
  unpackedCleanly: boolean;
  errors: string[];
  /** Files next to the archive that differ from its header, as code signing leaves them. */
  warnings: string[];
}

export interface AsarHeaderIntegrityReport {
  archivePath: string;
  valid: boolean;
  headerBytes: number;
  dataOffset: number;
  fileCount: number;
  /** Packed files whose content was compared with the SHA-256 blocks in the header. */
  verifiedFileCount: number;
  /** Packed files for which the header carries no hashes. */
  unhashedFileCount: number;
  archiveDigest: string;
  /** SHA-256 of the header text: the value that Electron compares with ElectronAsarIntegrity. */
  headerDigest: string;
  violations: string[];
}

interface ArchiveEntry {
  kind: "directory" | "file" | "link";
  path: string;
  start: number;
  size: number;
  executable: boolean;
  unpacked: boolean;
  integrity?: unknown;
  target: string;
}

export interface ManifestVerificationResult {
  valid: boolean;
  checkedFiles: number;
  computedMerkleRoot: string;
  expectedMerkleRoot?: string;
  missingFiles: string[];
  extraFiles: string[];
  modifiedFiles: string[];
  changedSymlinks: string[];
  errors: string[];
}

const EMPTY_MERKLE_ROOT = createHash("sha256").update("ceasefire:merkle:empty:v1").digest("hex");

function normalizeRelPosix(relPath: string): string {
  // A backslash is an ordinary character in a POSIX file name. Folding it into "/" would
  // let a file called "lib\\a.js" stand in for "lib/a.js".
  return relPath.split(sep).join(posix.sep);
}

/**
 * Locale-independent ordering used for manifests and Merkle leaves: plain
 * comparison of each path's UTF-8 bytes (no Unicode normalization, no case
 * folding). The old `localeCompare` order depended on the host's ICU default
 * locale, so the same manifest could hash to different roots on different machines.
 */
export function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf-8"), Buffer.from(b, "utf-8"));
}

/** True when `rel` (from path.relative) points outside its base: "..", "../x" or another drive. */
function escapesBase(rel: string): boolean {
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

function containsControlChars(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code === 0 || code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * Validates that an extraction target path does not escape the destination directory.
 * Rejects NUL bytes, control characters, backslash-encoded traversals, and directory escapes.
 */
export function assertPathConfinement(targetPath: string, rootDir: string): void {
  if (!targetPath || containsControlChars(targetPath)) {
    throw new Error(`Path traversal escape detected: path contains NUL or control characters`);
  }

  // Normalize Windows-style backslashes so hostile "..\\..\\etc\\passwd" fails on POSIX too
  const normalizedTarget = targetPath.replace(/\\/g, "/");
  if (normalizedTarget.startsWith("/") || /^[a-zA-Z]:/.test(normalizedTarget)) {
    const resolvedTargetAbs = resolve(normalizedTarget);
    const resolvedRootAbs = resolve(rootDir);
    const relAbs = relative(resolvedRootAbs, resolvedTargetAbs);
    if (escapesBase(relAbs)) {
      throw new Error(`Path traversal escape detected: '${targetPath}' resolves outside '${rootDir}'`);
    }
  }

  const resolvedTarget = resolve(rootDir, normalizedTarget);
  const resolvedRoot = resolve(rootDir);
  const rel = relative(resolvedRoot, resolvedTarget);

  if (escapesBase(rel)) {
    throw new Error(`Path traversal escape detected: '${targetPath}' resolves outside '${rootDir}'`);
  }
}

/**
 * Computes a deterministic, domain-separated SHA-256 Merkle root over an ASAR manifest.
 * Leaves are ordered by the UTF-8 bytes of their POSIX paths (see `compareUtf8`).
 */
export function computeMerkleRoot(manifest: AsarMemberManifest[]): string {
  if (manifest.length === 0) {
    return EMPTY_MERKLE_ROOT;
  }

  const sorted = [...manifest].sort((a, b) =>
    compareUtf8(normalizeRelPosix(a.path), normalizeRelPosix(b.path))
  );

  let layer: Buffer[] = sorted.map((entry) => {
    const h = createHash("sha256");
    h.update(Buffer.from([0x00]));
    h.update(normalizeRelPosix(entry.path), "utf-8");
    h.update(Buffer.from([0x00]));
    h.update(entry.sha256, "utf-8");
    return h.digest();
  });

  while (layer.length > 1) {
    const nextLayer: Buffer[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = i + 1 < layer.length ? layer[i + 1] : layer[i];
      const h = createHash("sha256");
      h.update(Buffer.from([0x01]));
      h.update(left);
      h.update(right);
      nextLayer.push(h.digest());
    }
    layer = nextLayer;
  }

  return layer[0].toString("hex");
}

function sha256(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Compares content with the `integrity` record that Electron's packer writes for each file. */
function findIntegrityError(content: Buffer, integrity: unknown): string | null {
  const record = integrity as { algorithm?: unknown; hash?: unknown; blockSize?: unknown; blocks?: unknown };
  if (!record || typeof record !== "object" || record.algorithm !== "SHA256") {
    return "integrity record does not use SHA256";
  }
  if (sha256(content) !== record.hash) return "content does not match its SHA-256 hash";
  const { blockSize, blocks } = record;
  if (!Number.isSafeInteger(blockSize) || (blockSize as number) < 1 || !Array.isArray(blocks)) {
    return "integrity record has no valid block list";
  }
  const size = blockSize as number;
  const expected: string[] = [];
  for (let at = 0; at < content.length; at += size) expected.push(sha256(content.subarray(at, at + size)));
  // Packers write either no block or one empty block for an empty file.
  if (content.length === 0 && blocks.length === 1) expected.push(sha256(""));
  if (blocks.length !== expected.length) return `has ${blocks.length} block hashes instead of ${expected.length}`;
  const wrong = expected.findIndex((hash, n) => hash !== blocks[n]);
  return wrong === -1 ? null : `block ${wrong} does not match its SHA-256 hash`;
}

function parseArchive(
  buf: Buffer,
  archivePath: string
): { report: AsarHeaderIntegrityReport; entries: ArchiveEntry[] } {
  const violations: string[] = [];
  const entries: ArchiveEntry[] = [];
  const report: AsarHeaderIntegrityReport = {
    archivePath,
    valid: false,
    headerBytes: 0,
    dataOffset: 0,
    fileCount: 0,
    verifiedFileCount: 0,
    unhashedFileCount: 0,
    archiveDigest: sha256(buf),
    headerDigest: "",
    violations,
  };
  const fail = (message: string) => {
    violations.push(message);
    return { report, entries: [] };
  };

  if (buf.length < 16) {
    return fail("Truncated ASAR archive: smaller than 16-byte Chromium Pickle header");
  }

  const sizePickleLen = buf.readUInt32LE(0);
  const headerSize = buf.readUInt32LE(4);
  const headerPayloadSize = buf.readUInt32LE(8);
  const headerJsonByteLen = buf.readUInt32LE(12);
  const dataOffset = 8 + headerSize;
  report.headerBytes = headerSize;
  report.dataOffset = dataOffset;

  if (sizePickleLen !== 4) {
    violations.push(`Unexpected ASAR size pickle framing (${sizePickleLen}, expected 4)`);
  }
  if (headerSize < 8 || dataOffset > buf.length) {
    return fail(`ASAR header size (${headerSize}) exceeds archive bounds (${buf.length})`);
  }
  if (headerJsonByteLen > headerPayloadSize || 16 + headerJsonByteLen > dataOffset) {
    return fail(`ASAR header JSON length (${headerJsonByteLen}) exceeds pickle bounds (${headerPayloadSize})`);
  }

  const headerText = buf.subarray(16, 16 + headerJsonByteLen);
  report.headerDigest = sha256(headerText);
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(headerText.toString("utf-8")) as Record<string, unknown>;
  } catch (err) {
    return fail(`Malformed ASAR header JSON: ${(err as Error).message}`);
  }
  if (!parsed || typeof parsed !== "object" || !parsed.files || typeof parsed.files !== "object") {
    return fail("ASAR header missing root 'files' object");
  }

  const payloadLength = buf.length - dataOffset;

  function inspectFile(child: Record<string, unknown>, path: string) {
    report.fileCount++;
    const size = child.size;
    const unpacked = child.unpacked === true;
    if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
      violations.push(`Invalid file size for '${path}': ${String(size)}`);
      return;
    }
    const entry: ArchiveEntry = {
      kind: "file",
      path,
      start: 0,
      size,
      executable: child.executable === true,
      unpacked,
      integrity: child.integrity,
      target: "",
    };
    entries.push(entry);
    if (unpacked) return;

    const raw = child.offset;
    const offset =
      typeof raw === "string" && /^\d+$/.test(raw) ? Number(raw) : typeof raw === "number" ? raw : Number.NaN;
    if (!Number.isSafeInteger(offset) || offset < 0) {
      violations.push(`Invalid file offset for '${path}': ${String(raw)}`);
      return;
    }
    if (offset + size > payloadLength) {
      violations.push(
        `ASAR entry '${path}' range [${offset}, ${offset + size}) exceeds payload bounds (${payloadLength})`
      );
      return;
    }
    entry.start = dataOffset + offset;
    if (child.integrity === undefined) {
      report.unhashedFileCount++;
      return;
    }
    const error = findIntegrityError(buf.subarray(entry.start, entry.start + size), child.integrity);
    if (error) violations.push(`ASAR entry '${path}' ${error}`);
    else report.verifiedFileCount++;
  }

  function inspectLink(link: string, path: string) {
    const target = link.replace(/\\/g, "/");
    if (target.startsWith("/") || /^[a-zA-Z]:/.test(target)) {
      violations.push(`ASAR symlink '${path}' points to absolute path '${link}'`);
      return;
    }
    const virtualRoot = "/ceasefire-virtual-asar-root";
    // The header stores targets relative to the archive root.
    const resolved = posix.resolve(virtualRoot, target);
    if (containsControlChars(target) || (resolved !== virtualRoot && !resolved.startsWith(`${virtualRoot}/`))) {
      violations.push(`ASAR symlink '${path}' escapes archive root via '${link}'`);
      return;
    }
    entries.push({
      kind: "link",
      path,
      start: 0,
      size: 0,
      executable: false,
      unpacked: false,
      target: posix.relative(posix.dirname(`${virtualRoot}/${path}`), resolved) || ".",
    });
  }

  function inspectNode(node: Record<string, unknown>, currentRel: string, depth: number) {
    if (depth > 64) {
      violations.push(`ASAR directory depth limit exceeded at '${currentRel}'`);
      return;
    }
    const files = node.files as Record<string, Record<string, unknown>>;
    for (const name of Object.keys(files).sort()) {
      if (
        !name ||
        name === "." ||
        name === ".." ||
        name.includes("/") ||
        name.includes("\\") ||
        containsControlChars(name)
      ) {
        violations.push(`Hostile ASAR entry name detected: ${JSON.stringify(name)} under '${currentRel || "/"}'`);
        continue;
      }

      const child = files[name];
      const path = currentRel ? `${currentRel}/${name}` : name;
      if (!child || typeof child !== "object") {
        violations.push(`Malformed ASAR metadata node at '${path}'`);
      } else if (typeof child.link === "string") {
        inspectLink(child.link, path);
      } else if (child.files && typeof child.files === "object") {
        entries.push({
          kind: "directory", path, start: 0, size: 0, executable: false, unpacked: false, target: "",
        });
        inspectNode(child, path, depth + 1);
      } else {
        inspectFile(child, path);
      }
    }
  }

  inspectNode(parsed, "", 0);
  report.valid = violations.length === 0;
  return { report, entries };
}

/**
 * Checks an ASAR archive without extracting it: header framing, entry names, symlink
 * targets, file ranges, and the SHA-256 block hashes of every packed file that has them.
 */
export async function verifyAsarHeaderIntegrity(
  archivePath: string
): Promise<AsarHeaderIntegrityReport> {
  let buf: Buffer;
  try {
    buf = await readFile(archivePath);
  } catch (err) {
    return {
      archivePath,
      valid: false,
      headerBytes: 0,
      dataOffset: 0,
      fileCount: 0,
      verifiedFileCount: 0,
      unhashedFileCount: 0,
      archiveDigest: "",
      headerDigest: "",
      violations: [`Unable to read ASAR archive: ${(err as Error).message}`],
    };
  }
  return parseArchive(buf, archivePath).report;
}

/** Reads a file that the archive keeps next to itself in `<archive>.unpacked`. */
async function readUnpackedFile(
  archivePath: string,
  entry: ArchiveEntry
): Promise<{ content: Buffer; difference: string | null }> {
  const root = await realpath(`${resolve(archivePath)}.unpacked`);
  const source = await realpath(join(root, entry.path));
  if (escapesBase(relative(root, source))) throw new Error("leaves the .unpacked folder through a symlink");
  const content = await readFile(source);
  const difference =
    content.length !== entry.size
      ? `has ${content.length} bytes instead of ${entry.size}`
      : entry.integrity === undefined
        ? null
        : findIntegrityError(content, entry.integrity);
  return { content, difference };
}

/**
 * Writes the entries into an empty folder. Symlinks come last and nothing is ever
 * overwritten, so no entry can be written through a link or replace another one, also
 * where the file system ignores case.
 */
async function writeEntries(
  buf: Buffer,
  archivePath: string,
  entries: ArchiveEntry[],
  destDir: string
): Promise<{ errors: string[]; warnings: string[] }> {
  const errors: string[] = [];
  const warnings: string[] = [];
  for (const entry of entries) {
    assertPathConfinement(entry.path, destDir);
    const path = join(destDir, entry.path);
    if (entry.kind === "directory") {
      await mkdir(path);
    } else if (entry.kind === "file") {
      let content = buf.subarray(entry.start, entry.start + entry.size);
      if (entry.unpacked) {
        try {
          const unpacked = await readUnpackedFile(archivePath, entry);
          content = unpacked.content;
          if (unpacked.difference) warnings.push(`Unpacked file '${entry.path}' ${unpacked.difference}`);
        } catch (err) {
          errors.push(`Unpacked file '${entry.path}': ${(err as Error).message}`);
          continue;
        }
      }
      await writeFile(path, content, { flag: "wx" });
      if (entry.executable) await chmod(path, 0o755);
    }
  }
  for (const entry of entries) {
    if (entry.kind === "link") await symlink(entry.target, join(destDir, entry.path));
  }
  return { errors, warnings };
}

async function collectSortedManifest(
  rootDir: string
): Promise<{ manifest: AsarMemberManifest[]; symlinks: SymlinkEntry[]; totalBytes: number; errors: string[] }> {
  const manifest: AsarMemberManifest[] = [];
  const symlinks: SymlinkEntry[] = [];
  const errors: string[] = [];
  let totalBytes = 0;
  const realRoot = await realpath(rootDir);

  async function walk(dir: string, relPrefix = "") {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => compareUtf8(a.name, b.name));

    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const relPath = relPrefix ? join(relPrefix, entry.name) : entry.name;

      const linkStat = await lstat(fullPath);
      if (linkStat.isSymbolicLink()) {
        symlinks.push({ path: normalizeRelPosix(relPath), target: await readlink(fullPath) });
        try {
          const resolvedLink = await realpath(fullPath);
          const relFromRoot = relative(realRoot, resolvedLink);
          if (escapesBase(relFromRoot)) {
            errors.push(`Symlink escape detected at '${normalizeRelPosix(relPath)}'`);
          }
        } catch {
          errors.push(`Dangling or unreadable symlink at '${normalizeRelPosix(relPath)}'`);
        }
        continue;
      }

      if (entry.isDirectory()) {
        await walk(fullPath, relPath);
      } else if (entry.isFile()) {
        const fileStat = await stat(fullPath);
        const fileBytes = await readFile(fullPath);
        const fileHash = createHash("sha256").update(fileBytes).digest("hex");

        totalBytes += fileStat.size;
        manifest.push({
          path: normalizeRelPosix(relPath),
          size: fileStat.size,
          sha256: fileHash,
        });
      }
    }
  }

  try {
    await walk(rootDir);
  } catch (err) {
    errors.push(`Manifest scan failure: ${(err as Error).message}`);
  }

  manifest.sort((a, b) => compareUtf8(a.path, b.path));
  symlinks.sort((a, b) => compareUtf8(a.path, b.path));
  return { manifest, symlinks, totalBytes, errors };
}

/**
 * Extracts an ASAR archive after checking it. The files are written to a private folder
 * first and moved into place as a whole, so a failed extraction leaves nothing behind.
 * A destination that already holds files is refused.
 */
export async function extractAsarArchive(
  archivePath: string,
  explicitDestDir?: string
): Promise<AsarExtractionResult> {
  const buf = await readFile(archivePath);
  const { report, entries } = parseArchive(buf, archivePath);
  if (!report.valid) {
    throw new Error(`ASAR header integrity pre-check failed: ${report.violations.join("; ")}`);
  }

  const target = explicitDestDir === undefined ? undefined : resolve(explicitDestDir);
  if (target !== undefined) {
    const existing = await readdir(target).catch((err: NodeJS.ErrnoException) => {
      if (err.code === "ENOENT") return null;
      throw err;
    });
    if (existing && existing.length > 0) throw new Error(`Destination '${explicitDestDir}' is not empty`);
    await mkdir(dirname(target), { recursive: true });
  }

  const workDir = await mkdtemp(
    target === undefined
      ? join(tmpdir(), "ceasefire-asar-extract-")
      : join(dirname(target), `.${basename(target)}.partial-`)
  );
  try {
    const written = await writeEntries(buf, archivePath, entries, workDir);
    const { manifest, symlinks, totalBytes, errors } = await collectSortedManifest(workDir);
    const escape = errors.find((e) => e.startsWith("Symlink escape"));
    if (escape) throw new Error(escape);
    if (target !== undefined) {
      await chmod(workDir, 0o755);
      await rmdir(target).catch(() => {});
      await rename(workDir, target);
    }
    const allErrors = [...written.errors, ...errors];
    return {
      archivePath,
      destinationDir: explicitDestDir ?? workDir,
      totalFiles: manifest.length,
      totalBytes,
      manifest,
      symlinks,
      archiveDigest: report.archiveDigest,
      merkleRoot: computeMerkleRoot(manifest),
      unpackedCleanly: allErrors.length === 0,
      errors: allErrors,
      warnings: written.warnings,
    };
  } catch (err) {
    await rm(workDir, { recursive: true, force: true });
    throw err;
  }
}

/**
 * Verifies an extracted directory on disk against an expected SHA-256 manifest and optional
 * Merkle root. Symlinks are not part of the Merkle root; they are compared when a list is given.
 */
export async function verifyManifest(
  extractedDir: string,
  expectedManifest: AsarMemberManifest[],
  expectedMerkleRoot?: string,
  expectedSymlinks?: SymlinkEntry[]
): Promise<ManifestVerificationResult> {
  const { manifest: actualManifest, symlinks, errors } = await collectSortedManifest(extractedDir);
  const computedMerkleRoot = computeMerkleRoot(actualManifest);

  const expectedByPath = new Map<string, AsarMemberManifest>();
  for (const item of expectedManifest) {
    expectedByPath.set(normalizeRelPosix(item.path), item);
  }

  const actualByPath = new Map<string, AsarMemberManifest>();
  for (const item of actualManifest) {
    actualByPath.set(normalizeRelPosix(item.path), item);
  }

  const missingFiles: string[] = [];
  const extraFiles: string[] = [];
  const modifiedFiles: string[] = [];

  for (const [p, expected] of expectedByPath.entries()) {
    const actual = actualByPath.get(p);
    if (!actual) {
      missingFiles.push(p);
    } else if (actual.sha256 !== expected.sha256 || actual.size !== expected.size) {
      modifiedFiles.push(p);
    }
  }

  for (const p of actualByPath.keys()) {
    if (!expectedByPath.has(p)) {
      extraFiles.push(p);
    }
  }

  const changedSymlinks: string[] = [];
  if (expectedSymlinks) {
    const expected = new Map(expectedSymlinks.map((l) => [l.path, l.target]));
    const actual = new Map(symlinks.map((l) => [l.path, l.target]));
    for (const path of new Set([...expected.keys(), ...actual.keys()])) {
      if (expected.get(path) !== actual.get(path)) changedSymlinks.push(path);
    }
    changedSymlinks.sort();
  }

  missingFiles.sort();
  extraFiles.sort();
  modifiedFiles.sort();

  if (expectedMerkleRoot && computedMerkleRoot !== expectedMerkleRoot) {
    errors.push(
      `Merkle root mismatch: expected ${expectedMerkleRoot}, computed ${computedMerkleRoot}`
    );
  }

  const valid =
    errors.length === 0 &&
    missingFiles.length === 0 &&
    extraFiles.length === 0 &&
    modifiedFiles.length === 0 &&
    changedSymlinks.length === 0;

  return {
    valid,
    checkedFiles: actualManifest.length,
    computedMerkleRoot,
    expectedMerkleRoot,
    missingFiles,
    extraFiles,
    modifiedFiles,
    changedSymlinks,
    errors,
  };
}
