# Changelog

## [0.4.1] - 2027-01-02

Security

- Sandbox: `validateRealPath` read `..` after a link as text, and a dangling link as if it stood in the folder it was named through. With a link in an allowed root that leads out of it, `root/link/../x` and `root/link/dangling` passed while the write landed outside. Paths are now walked the way the operating system walks them. A root that does not exist yet and is named through a link no longer blocks its own content.
- Sandbox: text that a URL reads as another host passed `validateNetworkEgress`: `127.0.0.1/` and `user@127.0.0.1` counted as public names, and `evil.test/.example.com` matched an allowed `*.example.com`. Such text is now refused as malformed.
- Sandbox: `sanitizeEnvironment` also removes `SHELLOPTS`, `PS4`, `PYTHONUSERBASE`, `PERLLIB`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and `GCONV_PATH`, which run code in bash, Python, Perl, Java and glibc.
- Gatekeeper: an action whose parameters the ledger cannot record, such as a `BigInt`, threw but stayed pending, so it could be approved and run without an `ACTION_PROPOSED` entry.

Fixed

- `npm test` in a fresh clone failed three command line tests, because they run the built files. It now builds first.

## [0.4.0] - 2026-12-24

Security

- Fuses: the inspector looked for a marker that no Electron binary contains and used wrong positions, so it could not read any real application. It now reads the real wire, finds the framework in a `.app`, and checks every architecture of a universal binary. The invented fuses `onlyLoadAppFromAsarStrict` and `loadBrowserProcessSpecificCode` are gone.
- ASAR: file contents are compared with the SHA-256 block hashes in the header, and the header with `ElectronAsarIntegrity` in `Info.plist`. Before, a changed file passed.
- ASAR: extraction no longer falls back to `npx`, which downloaded code. It is written here, complete or absent, and refuses a folder that already holds files. The audit deletes its extracted copy.
- ASAR: a file named `lib\a.js` could stand in for `lib/a.js` in a manifest check.
- Gatekeeper: callers received the live journal entry and could approve their own action or swap its parameters after approval. They now get copies.
- Gatekeeper: grants without a valid end never expired; unknown privileges were accepted; `*/secrets/*` as a deny rule missed deeper paths; patterns with many wildcards could hang. Identifiers are full UUIDs.
- Audit: an audited application could silence findings with `// ceasefire:ignore`. The comment now needs `--honor-ignore`.
- Sandbox: full-width and percent-encoded addresses, translated IPv4 and documentation ranges are blocked; many more loader and interpreter variables are removed.
- Signatures: a current time that is not a number skipped the replay check. More credential headers are left out of fingerprints.

Fixed

- Source search: finds `nodeIntegration:!0` and quoted keys as minifiers write them, reads hidden folders and more file types, reports columns and short snippets, and no longer takes quadratic time on hostile input.
- An audit that scanned nothing gave `PASS` with 100 points; it is `WARN`, or `BLOCK` with `--strict`.
- SARIF addresses are encoded, and every blocked audit has a result.
- Ordinary pages with a Turnstile widget or a vendor's name were reported as challenges; `Retry-After: 1.5` was read as a date.
- Z-scores used rounded statistics, so small values were always anomalies. `HysteresisTracker` flipped at once on `null`.
- A ledger entry without payload failed its own verification.
- `visualize` printed fixed results; it now runs the attacks.
- Unknown options, options without value and files of the wrong shape are errors. `--status 403abc` was accepted.

Added

- `verify --report` and `verifyAttestation` for signed reports; `verify --ledger --head`, which reveals entries cut off at the end.
- `audit` accepts a `.app`; `--include-dependencies`; `warnings` in reports; symbolic links in manifests.

Changed

- `replayActions` reports `matchesSimulated` for actions that are not committed yet; `committedResult` exists only after the commit.
- README rewritten: commands, scripts and features that did not exist are removed.

## [0.3.1] - 2026-12-22

Fixed

- `@ceasefire/defender` `computeMerkleRoot` and the manifest scan behind `extractAsarArchive` / `verifyManifest` sorted paths with `localeCompare`, which follows the host's ICU default locale. The same manifest could give different roots on different machines, breaking INV-05: with `a.js`, `ä.js`, `z.js` an `en_US` host and an `sv_SE` host produced different roots, and mixed-case paths were affected the same way. Paths are now ordered by their UTF-8 bytes (`compareUtf8`, exported; no normalization or case folding). The AST scan walk in `analyzeUnpackedAst` uses the same order.
- Root change: only manifests containing uppercase, non-ASCII or other paths whose collation order differs from byte order get a new root. Pure-ASCII lowercase manifests keep their 0.3.0 roots (pinned by a test). There is no separate manifest format version field; the leaf and node hash layout is unchanged.

Tests

- 33 -> 36 tests: byte-order check against an independent reference Merkle implementation, a cross-locale check that spawns Node under `en_US`, `sv_SE` and `tr_TR`, and a pinned 0.3.0 root for an ASCII-lowercase manifest.

All packages move to `0.3.1` together.

## [0.3.0] - 2026-12-22

Security

- `@ceasefire/core` `isPrivateOrReservedHost` / `validateNetworkEgress`: loopback and private targets got through the SSRF guard when spelled differently. `::ffff:7f00:1` (the form `new URL("http://[::ffff:127.0.0.1]/").hostname` produces), `0:0:0:0:0:0:0:1`, `::127.0.0.1`, `64:ff9b::7f00:1`, `2002:7f00:1::`, `127.1`, `0x7f.1`, `localhost.` and `127.0.0.1.` were all classified public. Hosts are now parsed as real IPv4 (inet_aton forms) and IPv6 (any spelling, zone IDs, embedded IPv4) addresses. Benchmarking (198.18.0.0/15), IETF (192.0.0.0/24), multicast/reserved/broadcast (224.0.0.0/3), site-local, multicast and Teredo IPv6 are now blocked too, and unparseable IPv6 literals fail closed.
- `@ceasefire/core` `validateRealPath`: a dangling symlink inside a root that pointed outside it passed (`existsSync` is false for a dangling link, so the link name was treated as a new file inside the root, and a write would create the file outside). Dangling links are now followed to their target, with symlink loops failing closed after 40 hops.
- `@ceasefire/core` `GatekeeperMesh`: empty path segments let requests dodge explicit deny rules. With a grant on `edge/kv/**` and a deny on `edge/kv/secrets/*`, `edge/kv//secrets/token` was allowed; `edge/kv/root/` likewise slipped past an exact deny on `edge/kv/root`. Resources and patterns with empty segments (`a//b`, leading or trailing `/`) are now rejected. This is fail-closed: identifiers of that shape that used to be accepted are now denied.
- Dependencies: `@electron/asar` 4.3.1 -> 4.3.4; npm overrides move to `glob` 14.0.9 and `minimatch` 11.0.21 (from 14.0.4 / 11.0.5, flagged by GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g, GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4, GHSA-hqmv-qgp3-jx75). `npm audit`: 2 (1 high, 1 moderate) -> 0.

Fixed

- `canonicalJson` broke on values `JSON.stringify` handles: `[1, undefined]` produced the invalid `[1,]` (so `AuditLedger.append` threw), and a `Date` serialized as `{}` (its timestamp silently dropped from the hash). It now follows `JSON.stringify` semantics (`toJSON()`, `null` for undefined/functions in arrays, dropped in objects). Ledgers written by 0.2.0 verify unchanged, since stored payloads were already plain JSON.
- Sandbox root checks and ASAR path confinement treated any name starting with `..` (for example `..cache/x` or an archive entry `..config/app.json`) as an escape. Only `..` itself and `../` prefixes count now.

Performance

- `GatekeeperMesh` caches compiled glob regexes per pattern: `checkAccess` against 50 `**` glob grants 27.7 us -> 3.8 us per call. The bundled `ceasefire bench` `core.gatekeeper.checkAccess` goes from 4.6 us to 3.4 us.
- `AuditLedger.append` serializes the payload once instead of three times (the preimage is built around the canonical payload string, byte-identical to before): 7.3 us -> 4.4 us per HMAC-tagged append.

Tests

- 25 -> 33 tests, including byte-level checks that ledger hashes match `canonicalJson` of the entry fields.

All packages (`@ceasefire/cli`, `@ceasefire/core`, `@ceasefire/defender`, `@ceasefire/waf`) move to `0.3.0` together.

## [0.2.0] - 2026-11-21

Added

- `@ceasefire/core`:
  - Subject-scoped capability grants, explicit deny rules with deny-over-allow precedence, per-grant usage quotas (`maxUses`), grant revocation (`revokeGrant`, `revokeAllForSubject`), and expired-grant pruning (`pruneExpiredGrants`).
  - Tamper-evident hash-chained `AuditLedger` with `canonicalJson` serialization, constant-time HMAC-SHA256 authentication, `verifyLedger`, two-phase `commitAction`, and deterministic `replayActions`.
  - Hardened `SandboxEnvironment`: symlink escape detection (`validateRealPath`), NUL/control-char rejection, `strictRoots` fail-closed mode, SSRF/obfuscated private IP blocking (`isPrivateOrReservedHost`), host egress allowlisting, memory budget checks, and dangerous environment variable sanitization.
  - Exported `CEASEFIRE_VERSION` constant (`"0.2.0"`).
- `@ceasefire/defender`:
  - Static pre-extraction Chromium Pickle ASAR header verification (`verifyAsarHeaderIntegrity`) detecting hostile traversal entry names, escaping symlinks, and out-of-bounds file ranges before unpacking.
  - Deterministic sorted manifests, domain-separated SHA-256 Merkle root (`computeMerkleRoot`), and on-disk integrity verification (`verifyManifest`).
  - Expanded static security scanner rules (`CF-ELEC-001..006`, `CF-RCE-001..002`, `CF-IPC-001..002`, `CF-PROTO-001`) covering `webSecurity`, `sandbox`, `enableRemoteModule`, `contextBridge` raw exposure, `child_process` shell sinks, and prototype pollution.
  - SARIF v2.1.0 report exporter (`toSarifReport`), strict audit mode, deterministic timestamps/relative paths, optional HMAC attestation signatures, and `buildFuseWirePayload` / truncated fuse wire detection.
- `@ceasefire/waf`:
  - `RollingZScoreMonitor` for bounded sliding-window anomaly detection.
  - Deterministic `fnv1a32`, `fnv1a64`, and zero-retention `fingerprintRequest` (redacting credentials and volatile headers).
  - Expanded challenge detector (`aws-waf`, RFC 9110 HTTP-date `Retry-After`, confidence scoring, bounded body scan, prototype-pollution-safe header maps).
  - Hardened HMAC signature verification with strict timestamp/hex validation and zero-downtime key rotation (`verifySignatureWithKeys`).
- `@ceasefire/cli`:
  - Added `verify` (`--asar`, `--input --manifest`, `--ledger`), `inspect-waf`, `bench`, and `--version` subcommands.
  - Added `--json`, `--sarif`, `--output`, `--strict`, `--deterministic`, `--manifest`, and `--hmac-secret` flags.
- Tests:
  - Added unit, adversarial, and end-to-end test suites across `@ceasefire/core`, `@ceasefire/waf`, `@ceasefire/defender`, and `@ceasefire/cli` (25 passing tests across 5 suites).

All packages (`@ceasefire/cli`, `@ceasefire/core`, `@ceasefire/defender`, `@ceasefire/waf`) move to `0.2.0` together.

## 0.1.1

Security

- npm overrides pin `glob` 14.0.4 and `minimatch` 11.0.5 under `@electron/asar`, replacing versions with 3 moderate advisories. `npm audit` now reports none.
- Checked with `npm run build`, `npm test` (5 passing), `ceasefire visualize`, and an `@electron/asar` pack, list and extract round trip.

All packages (`@ceasefire/cli`, `core`, `defender`, `waf`) move to 0.1.1 together.

## 0.1.0

- First release.
