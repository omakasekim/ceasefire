# Changelog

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
