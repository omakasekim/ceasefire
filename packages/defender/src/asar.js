import { spawn } from "node:child_process";
import { mkdtemp, readdir, readFile, stat, lstat, realpath } from "node:fs/promises";
import { join, resolve, relative, isAbsolute, posix, sep } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";

                                     
               
               
                 
 

                                       
                      
                         
                     
                     
                                 
                        
                     
                           
                   
 

                                            
                      
                 
                      
                     
                    
                        
                       
 

                                             
                 
                       
                             
                              
                         
                       
                          
                   
 

const EMPTY_MERKLE_ROOT = createHash("sha256").update("ceasefire:merkle:empty:v1").digest("hex");

function normalizeRelPosix(relPath        )         {
  return relPath.split(sep).join(posix.sep).replace(/\\/g, "/");
}

/**
 * Locale-independent ordering used for manifests and Merkle leaves: plain
 * comparison of each path's UTF-8 bytes (no Unicode normalization, no case
 * folding). The old `localeCompare` order depended on the host's ICU default
 * locale, so the same manifest could hash to different roots on different machines.
 */
export function compareUtf8(a        , b        )         {
  return Buffer.compare(Buffer.from(a, "utf-8"), Buffer.from(b, "utf-8"));
}

/** True when `rel` (from path.relative) points outside its base: "..", "../x" or another drive. */
function escapesBase(rel        )          {
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

function containsControlChars(input        )          {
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
export function assertPathConfinement(targetPath        , rootDir        )       {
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
export function computeMerkleRoot(manifest                      )         {
  if (manifest.length === 0) {
    return EMPTY_MERKLE_ROOT;
  }

  const sorted = [...manifest].sort((a, b) =>
    compareUtf8(normalizeRelPosix(a.path), normalizeRelPosix(b.path))
  );

  let layer           = sorted.map((entry) => {
    const h = createHash("sha256");
    h.update(Buffer.from([0x00]));
    h.update(normalizeRelPosix(entry.path), "utf-8");
    h.update(Buffer.from([0x00]));
    h.update(entry.sha256, "utf-8");
    return h.digest();
  });

  while (layer.length > 1) {
    const nextLayer           = [];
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

/**
 * Statically parses and verifies the binary Chromium Pickle header of an ASAR archive
 * BEFORE extraction, detecting traversal entries, out-of-bounds offsets, and escaping symlinks.
 */
export async function verifyAsarHeaderIntegrity(
  archivePath        
)                                     {
  const violations           = [];
  let buf        ;
  try {
    buf = await readFile(archivePath);
  } catch (err) {
    return {
      archivePath,
      valid: false,
      headerBytes: 0,
      dataOffset: 0,
      fileCount: 0,
      archiveDigest: "",
      violations: [`Unable to read ASAR archive: ${(err         ).message}`],
    };
  }

  const archiveDigest = createHash("sha256").update(buf).digest("hex");

  if (buf.length < 16) {
    return {
      archivePath,
      valid: false,
      headerBytes: 0,
      dataOffset: 0,
      fileCount: 0,
      archiveDigest,
      violations: ["Truncated ASAR archive: smaller than 16-byte Chromium Pickle header"],
    };
  }

  const sizePickleLen = buf.readUInt32LE(0);
  const headerSize = buf.readUInt32LE(4);
  const headerPayloadSize = buf.readUInt32LE(8);
  const headerJsonByteLen = buf.readUInt32LE(12);

  if (sizePickleLen !== 4) {
    violations.push(`Unexpected ASAR size pickle framing (${sizePickleLen}, expected 4)`);
  }

  const dataOffset = 8 + headerSize;
  if (headerSize < 8 || dataOffset > buf.length) {
    violations.push(`ASAR header size (${headerSize}) exceeds archive bounds (${buf.length})`);
    return {
      archivePath,
      valid: false,
      headerBytes: headerSize,
      dataOffset,
      fileCount: 0,
      archiveDigest,
      violations,
    };
  }

  if (headerJsonByteLen > headerPayloadSize || 16 + headerJsonByteLen > dataOffset) {
    violations.push(
      `ASAR header JSON length (${headerJsonByteLen}) exceeds pickle bounds (${headerPayloadSize})`
    );
    return {
      archivePath,
      valid: false,
      headerBytes: headerSize,
      dataOffset,
      fileCount: 0,
      archiveDigest,
      violations,
    };
  }

  const jsonStr = buf.subarray(16, 16 + headerJsonByteLen).toString("utf-8");
  let parsed                         ;
  try {
    parsed = JSON.parse(jsonStr)                           ;
  } catch (err) {
    violations.push(`Malformed ASAR header JSON: ${(err         ).message}`);
    return {
      archivePath,
      valid: false,
      headerBytes: headerSize,
      dataOffset,
      fileCount: 0,
      archiveDigest,
      violations,
    };
  }

  if (!parsed || typeof parsed !== "object" || !parsed.files || typeof parsed.files !== "object") {
    violations.push("ASAR header missing root 'files' object");
    return {
      archivePath,
      valid: false,
      headerBytes: headerSize,
      dataOffset,
      fileCount: 0,
      archiveDigest,
      violations,
    };
  }

  const payloadLength = buf.length - dataOffset;
  let fileCount = 0;

  function inspectNode(node                         , currentRel        , depth        ) {
    if (depth > 64) {
      violations.push(`ASAR directory depth limit exceeded at '${currentRel}'`);
      return;
    }

    const files = node.files                                                       ;
    if (files && typeof files === "object") {
      for (const name of Object.keys(files).sort()) {
        if (
          !name ||
          name === "." ||
          name === ".." ||
          name.includes("/") ||
          name.includes("\\") ||
          containsControlChars(name)
        ) {
          violations.push(`Hostile ASAR entry name detected: '${name}' under '${currentRel || "/"}'`);
          continue;
        }

        const child = files[name];
        const nextRel = currentRel ? `${currentRel}/${name}` : name;
        if (!child || typeof child !== "object") {
          violations.push(`Malformed ASAR metadata node at '${nextRel}'`);
          continue;
        }

        if (typeof child.link === "string") {
          const linkTarget = child.link.replace(/\\/g, "/");
          if (linkTarget.startsWith("/") || /^[a-zA-Z]:/.test(linkTarget)) {
            violations.push(`ASAR symlink '${nextRel}' points to absolute path '${child.link}'`);
          } else {
            const virtualRoot = "/ceasefire-virtual-asar-root";
            const resolved = posix.resolve(virtualRoot, posix.dirname(nextRel), linkTarget);
            if (resolved !== virtualRoot && !resolved.startsWith(`${virtualRoot}/`)) {
              violations.push(`ASAR symlink '${nextRel}' escapes archive root via '${child.link}'`);
            }
          }
          continue;
        }

        if (child.files && typeof child.files === "object") {
          inspectNode(child, nextRel, depth + 1);
          continue;
        }

        fileCount++;
        const isUnpacked = child.unpacked === true;
        const sizeVal = child.size;
        if (typeof sizeVal !== "number" || !Number.isInteger(sizeVal) || sizeVal < 0) {
          violations.push(`Invalid file size for '${nextRel}': ${String(sizeVal)}`);
        }

        if (!isUnpacked) {
          const offsetRaw = child.offset;
          const offsetNum =
            typeof offsetRaw === "string" && /^\d+$/.test(offsetRaw)
              ? Number(offsetRaw)
              : typeof offsetRaw === "number"
              ? offsetRaw
              : Number.NaN;

          if (!Number.isSafeInteger(offsetNum) || offsetNum < 0) {
            violations.push(`Invalid file offset for '${nextRel}': ${String(offsetRaw)}`);
          } else if (typeof sizeVal === "number" && offsetNum + sizeVal > payloadLength) {
            violations.push(
              `ASAR entry '${nextRel}' range [${offsetNum}, ${offsetNum + sizeVal}) exceeds payload bounds (${payloadLength})`
            );
          }
        }
      }
    }
  }

  inspectNode(parsed, "", 0);

  return {
    archivePath,
    valid: violations.length === 0,
    headerBytes: headerSize,
    dataOffset,
    fileCount,
    archiveDigest,
    violations,
  };
}

async function runAsarExtract(archivePath        , destDir        )                {
  try {
    const asarMod = await import("@electron/asar");
    const extractAll = asarMod.extractAll ?? asarMod.default?.extractAll;
    if (typeof extractAll === "function") {
      extractAll(resolve(archivePath), resolve(destDir));
      return;
    }
  } catch {
    // Fallback to CLI invocation below if package cannot be imported directly
  }

  await new Promise      ((res, rej) => {
    const child = spawn("npx", ["@electron/asar", "extract", resolve(archivePath), resolve(destDir)], {
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });

    child.on("close", (code) => {
      if (code === 0) {
        res();
      } else {
        rej(new Error(`npx @electron/asar extract failed with code ${code}: ${stderr}`));
      }
    });

    child.on("error", (err) => {
      rej(err);
    });
  });
}

async function collectSortedManifest(
  rootDir        
)                                                                                    {
  const manifest                       = [];
  const errors           = [];
  let totalBytes = 0;
  const realRoot = await realpath(rootDir);

  async function walk(dir        , relPrefix = "") {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => compareUtf8(a.name, b.name));

    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const relPath = relPrefix ? join(relPrefix, entry.name) : entry.name;

      assertPathConfinement(relPath, rootDir);

      const linkStat = await lstat(fullPath);
      if (linkStat.isSymbolicLink()) {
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
    errors.push(`Manifest scan failure: ${(err         ).message}`);
  }

  manifest.sort((a, b) => compareUtf8(a.path, b.path));
  return { manifest, totalBytes, errors };
}

/**
 * Extracts an ASAR archive atomically to a dedicated scratch or destination directory
 * after pre-validating its binary header integrity.
 */
export async function extractAsarArchive(
  archivePath        ,
  explicitDestDir         
)                                {
  const headerCheck = await verifyAsarHeaderIntegrity(archivePath);
  if (!headerCheck.valid) {
    throw new Error(
      `ASAR header integrity pre-check failed: ${headerCheck.violations.join("; ")}`
    );
  }

  const destDir = explicitDestDir ?? (await mkdtemp(join(tmpdir(), "ceasefire-asar-extract-")));
  await runAsarExtract(archivePath, destDir);

  const { manifest, totalBytes, errors } = await collectSortedManifest(destDir);
  const merkleRoot = computeMerkleRoot(manifest);

  return {
    archivePath,
    destinationDir: destDir,
    totalFiles: manifest.length,
    totalBytes,
    manifest,
    archiveDigest: headerCheck.archiveDigest,
    merkleRoot,
    unpackedCleanly: errors.length === 0,
    errors,
  };
}

/**
 * Verifies an extracted directory on disk against an expected SHA-256 manifest and optional Merkle root.
 */
export async function verifyManifest(
  extractedDir        ,
  expectedManifest                      ,
  expectedMerkleRoot         
)                                      {
  const { manifest: actualManifest, errors } = await collectSortedManifest(extractedDir);
  const computedMerkleRoot = computeMerkleRoot(actualManifest);

  const expectedByPath = new Map                            ();
  for (const item of expectedManifest) {
    expectedByPath.set(normalizeRelPosix(item.path), item);
  }

  const actualByPath = new Map                            ();
  for (const item of actualManifest) {
    actualByPath.set(normalizeRelPosix(item.path), item);
  }

  const missingFiles           = [];
  const extraFiles           = [];
  const modifiedFiles           = [];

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
    modifiedFiles.length === 0;

  return {
    valid,
    checkedFiles: actualManifest.length,
    computedMerkleRoot,
    expectedMerkleRoot,
    missingFiles,
    extraFiles,
    modifiedFiles,
    errors,
  };
}
