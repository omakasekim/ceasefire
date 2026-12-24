# Ceasefire (`ceasefire`)

> **Audit Electron applications, gate privileged actions, and recognise bot challenges, all on your own machine.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Runtime: Node >= 22.13](https://img.shields.io/badge/Runtime-Node_%3E%3D_22.13-green.svg)](package.json)

Ceasefire is a set of four small TypeScript packages and a command line. They use only what Node.js brings along, make no network calls, and give the same output for the same input.

| Package | What it does |
| :--- | :--- |
| [`@ceasefire/defender`](packages/defender) | Checks and extracts ASAR archives, reads Electron fuses, searches sources for dangerous settings, writes signed reports and SARIF |
| [`@ceasefire/core`](packages/core) | Capability grants and deny rules, two-phase actions with operator approval, a hash-chained audit ledger, path, network and environment checks |
| [`@ceasefire/waf`](packages/waf) | Recognises Cloudflare, DataDome, Akamai, PerimeterX and AWS WAF challenges, holds back flapping values, rolling Z-scores, HMAC signatures |
| [`@ceasefire/cli`](packages/cli) | The `ceasefire` command |

## Quick start

```bash
git clone https://github.com/omakasekim/ceasefire && cd ceasefire
npm install
npm run build
npm test

node packages/cli/dist/cli.mjs audit --input /Applications/TargetApp.app
```

The examples below write `ceasefire` for `node packages/cli/dist/cli.mjs`.

## Audit an Electron application

```bash
ceasefire audit --input /Applications/TargetApp.app --output report.json
ceasefire audit --input app.asar --binary ./electron --strict
ceasefire audit --input ./src --deterministic --sarif > audit.sarif
```

`--input` is an application bundle, an `app.asar`, or a folder of sources. The target is only read, never run.

1. **Fuses.** The fuse wire is read from `--binary`, or from the bundle that the archive is in. `runAsNode`, `enableNodeOptionsEnvironmentVariable` and `enableNodeCliInspectArguments` must be off; `enableEmbeddedAsarIntegrityValidation` and `onlyLoadAppFromAsar` must be on. In a universal binary every architecture has to pass. Many applications fail here, because Electron's defaults are the weaker ones.
2. **Archive.** The header, entry names, link targets and file ranges are checked, and every packed file is compared with the SHA-256 block hashes in the header. If `Info.plist` holds a hash of the header (`ElectronAsarIntegrity`), that is compared too.
3. **Sources.** The archive is extracted to a private temporary folder, searched, and the folder is deleted.
4. **Report.** JSON with the reasons for the verdict, or SARIF 2.1.0. `--hmac-secret` signs the JSON report, and `verify --report` checks the signature.

The verdict is `BLOCK` (exit code 2) for a failed fuse, a damaged archive or a critical finding, `WARN` for a low score or when nothing could be scanned, otherwise `PASS`. `--strict` also blocks on high findings, on a score below 85, and when nothing was scanned.

What the source search does not do:

- It matches patterns line by line, also in minified code. It does not parse JavaScript or follow data. A setting that is computed or split over lines is missed; one inside a comment is reported.
- `node_modules` and `.git` are left out, and the report says so. `--include-dependencies` reads `node_modules` as well.
- `// ceasefire:ignore` counts only with `--honor-ignore`, meant for your own sources. An application under audit cannot silence its findings.

For files next to the archive (`app.asar.unpacked`), a difference from the header is a note, not a failure: signing native modules after packing changes them.

## Extract and verify

```bash
ceasefire extract --input app.asar --target ./unpacked --manifest manifest.json
ceasefire verify --asar app.asar
ceasefire verify --input ./unpacked --manifest manifest.json
ceasefire verify --ledger ledger.json --head <hash> --hmac-secret <secret>
ceasefire verify --report report.json --hmac-secret <secret>
```

Extraction writes to a temporary folder and moves it into place at the end. A failed extraction leaves nothing behind, and a target that already holds files is refused. Links that lead out of the archive are rejected.

The manifest lists the SHA-256 of every file and a Merkle root over them, ordered by the UTF-8 bytes of each path, so the root is the same on every machine. Symbolic links are listed on their own and are not part of the root. Roots recorded before 0.3.1 for manifests with uppercase or non-ASCII paths must be recomputed.

A hash chain shows changes inside a ledger, but not that entries were cut off at the end, or that someone rewrote all of it. Keep the head hash somewhere else and pass it as `--head`, and use an HMAC secret. The environment variable `CEASEFIRE_HMAC_SECRET` keeps the secret out of the process list.

## Gate privileged actions

```js
import { GatekeeperMesh } from "@ceasefire/core";

const mesh = new GatekeeperMesh();
mesh.registerGrant({ resourcePattern: "edge/kv/**", privilege: "WRITE", expiresAtMs: Date.now() + 60_000 });
mesh.registerDenyRule({ resourcePattern: "edge/kv/secrets/*", privilege: "READ" });
mesh.checkAccess("edge/kv/secrets/token", "READ"); // false: deny rules win

const action = mesh.proposeAction("db/drop", { table: "old" }, () => ({ dropped: true }));
// The caller continues with action.simulatedResult; nothing has happened yet.
mesh.resolveAction(action.actionId, true); // the operator approves
mesh.commitAction(action.actionId, ({ table }) => dropTable(table));
```

- Nothing is allowed without a grant, and every grant has an end.
- Callers get copies of actions. The code that proposes an action can neither approve it by changing its status nor swap the parameters after approval.
- `*` stays within one segment and `**` crosses them. A single `*` at the end covers everything below; in a deny rule that also holds after other wildcards (`*/secrets/*`).
- Resources and patterns may not contain empty segments, `.` or `..`, backslashes or control characters.

The mesh is a library inside your process. It does not isolate code: whoever can call `resolveAction` is the operator.

`SandboxEnvironment` answers whether a path, host or environment is acceptable; your code has to ask it.

- `validateRealPath` follows links, also dangling ones, to where a write would land.
- `validateNetworkEgress` recognises private and reserved addresses in every spelling: `2130706433`, `0x7f.1`, `127.1`, full-width digits, IPv4 inside IPv6, NAT64, 6to4. It does not resolve DNS names, so check the resolved address too.
- `sanitizeEnvironment` removes variables that make loaders, shells and interpreters run other code (`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHONPATH` and others).

## Recognise bot challenges

```bash
ceasefire inspect-waf \
  --headers '{"server":"cloudflare","cf-mitigated":"challenge","retry-after":"30"}' \
  --status 403 --body '<html>__cf_chl_opt</html>' --json
```

The rules are fixed and readable in [`detector.ts`](packages/waf/src/detector.ts). Vendor scripts and widgets are also part of pages that load normally, so on their own they count only together with a status that refuses the request. The request fingerprint uses FNV-1a, leaves out the values of credential headers, and is meant for grouping, not for security.

`HysteresisTracker` accepts a changed value only after several equal observations. `RollingZScoreMonitor` marks outliers against a rolling mean and deviation.

## Self-test and benchmark

```bash
ceasefire visualize
ceasefire bench --iterations 500 --json
```

`visualize` runs five harmless attacks against the real functions in a temporary folder and shows what happened. A defense that fails is shown as `BREACHED`, and the exit code is 2.

```text
CEASEFIRE ATTACK AND DEFENSE SELF-TEST
┌──────────────────────┬───────────────────────────────────────┬──────────────────────────────────────┬─────────────┐
│ Attack Phase         │ Red Team Attack Vector                │ Blue Team Defense                    │ Status      │
├──────────────────────┼───────────────────────────────────────┼──────────────────────────────────────┼─────────────┤
│ Archive Traversal    │ ASAR entry ../evil.js                 │ verifyAsarHeaderIntegrity()          │ BLOCKED     │
│ Binary Hardening     │ runAsNode on, onlyLoadAppFromAsar off │ inspectElectronFuses()               │ BLOCKED     │
│ Code Injection       │ Minified nodeIntegration:!0           │ analyzeUnpackedAst()                 │ INTERCEPTED │
│ Edge State Spoofing  │ One-tick flip and a challenge page    │ HysteresisTracker, detectChallenge() │ MITIGATED   │
│ Privilege Escalation │ Self-approved database/drop_table     │ GatekeeperMesh                       │ BLOCKED     │
└──────────────────────┴───────────────────────────────────────┴──────────────────────────────────────┴─────────────┘
```

Exit codes of all commands: 0 passed, 1 wrong usage or unreadable input, 2 blocked or failed verification. Unknown or incomplete options are errors, so a typing mistake never means a weaker check.

## Guarantees

| ID | Name | Meaning |
| :--- | :--- | :--- |
| **INV-01** | `ZERO_REMOTE_INFERENCE` | No package makes network calls. |
| **INV-02** | `ATOMIC_UNPACK_CONFINEMENT` | Extraction rejects entries and links that leave the target, and is complete or absent. |
| **INV-03** | `FUSE_ENFORCEMENT_PARITY` | An audit that finds a critical fuse in the wrong state exits with code 2. For an archive outside a bundle and without `--binary`, the report notes that fuses were not checked. |
| **INV-04** | `CONSTANT_TIME_VERIFICATION` | HMAC signatures are compared with `crypto.timingSafeEqual`. |
| **INV-05** | `DETERMINISTIC_REPRODUCIBILITY` | The same input gives byte-identical audit reports with `--deterministic`. |

## Development

The `.ts` files in `packages/*/src` are the source. `npm run build` strips their types into the `.js` files beside them, which are committed, and into `dist`, which is not. Run it before `npm test`. `@electron/asar` is used only by the tests, as the reference for packing and extraction.

## License & Attribution

Ceasefire is released under the **Apache License, Version 2.0**.  
See [`LICENSE`](LICENSE) for details.

Developed by **Jeong Hoon (Jeffrey) Kim** ([@omakasekim](https://github.com/omakasekim))  
Systems Security Researcher & Applied Cryptographer  
Hanyang University, Seoul, South Korea  
*Affiliated Systems: [sentinel-kit](https://github.com/omakasekim/sentinel-kit), [rea](https://github.com/omakasekim/rea), [zk-hyperVM](https://github.com/omakasekim/zk-hyperVM)*
