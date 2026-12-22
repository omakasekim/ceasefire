import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { assertPathConfinement } from "../src/index.js";

describe("@ceasefire/defender regressions (0.3.0)", () => {
  it("accepts archive entries whose names merely start with '..'", () => {
    assert.doesNotThrow(() => assertPathConfinement("..config/app.json", "/tmp/extract"));
    assert.doesNotThrow(() => assertPathConfinement("assets/...hidden", "/tmp/extract"));
    assert.throws(() => assertPathConfinement("../escape", "/tmp/extract"), /Path traversal/);
    assert.throws(() => assertPathConfinement("a/../../escape", "/tmp/extract"), /Path traversal/);
    assert.throws(() => assertPathConfinement("..", "/tmp/extract"), /Path traversal/);
    assert.throws(() => assertPathConfinement("..\\..\\etc\\passwd", "/tmp/extract"), /Path traversal/);
  });
});

describe("@ceasefire/defender regressions (0.3.1): locale-independent Merkle ordering", () => {
  const leaf = (path, i = 0) => ({ path, size: 1, sha256: String(i % 10).repeat(64) });
  const byUtf8 = (a, b) => Buffer.compare(Buffer.from(a, "utf-8"), Buffer.from(b, "utf-8"));
  const mixed = ["z.js", "ä.js", "a.js", "B.js", "Zeta/x.js", "émoji-😀.txt", "\uFF21.js", "İ.js", "ı.js"];

  it("orders leaves by UTF-8 bytes, so input order never matters", async () => {
    const { computeMerkleRoot } = await import("../src/index.js");
    const manifest = mixed.map((p, i) => leaf(p, i));
    const { createHash } = await import("node:crypto");
    const sha = (...parts) => {
      const h = createHash("sha256");
      for (const part of parts) h.update(part);
      return h.digest();
    };
    let layer = [...manifest]
      .sort((a, b) => byUtf8(a.path, b.path))
      .map((e) => sha(Buffer.from([0]), Buffer.from(e.path, "utf-8"), Buffer.from([0]), Buffer.from(e.sha256, "utf-8")));
    while (layer.length > 1) {
      const next = [];
      for (let i = 0; i < layer.length; i += 2) next.push(sha(Buffer.from([1]), layer[i], layer[i + 1] ?? layer[i]));
      layer = next;
    }
    const reference = layer[0].toString("hex");
    assert.equal(computeMerkleRoot(manifest), reference);
    assert.equal(computeMerkleRoot([...manifest].reverse()), reference);
  });

  it("produces the same root under sv_SE, tr_TR and en_US default locales", async () => {
    const { execFileSync } = await import("node:child_process");
    const { fileURLToPath } = await import("node:url");
    const modUrl = new URL("../src/index.js", import.meta.url).href;
    const script = `import(${JSON.stringify(modUrl)}).then((m) => {
      const ps = ${JSON.stringify(mixed)};
      process.stdout.write(m.computeMerkleRoot(ps.map((p, i) => ({ path: p, size: 1, sha256: String(i % 10).repeat(64) }))));
    });`;
    const roots = ["en_US.UTF-8", "sv_SE.UTF-8", "tr_TR.UTF-8"].map((loc) =>
      execFileSync(process.execPath, ["-e", script], {
        env: { ...process.env, LANG: loc, LC_ALL: loc },
        cwd: fileURLToPath(new URL(".", import.meta.url)),
      }).toString()
    );
    assert.match(roots[0], /^[0-9a-f]{64}$/);
    assert.equal(roots[1], roots[0]);
    assert.equal(roots[2], roots[0]);
  });

  it("keeps 0.3.0 roots for pure-ASCII lowercase manifests", async () => {
    const { computeMerkleRoot } = await import("../src/index.js");
    const paths = ["app/main.js", "app/preload.js", "node_modules/x/index.js", "package.json", "assets/logo.png"];
    const manifest = paths.map((p) => ({ path: p, size: 1, sha256: "0".repeat(64) }));
    // Root produced by v0.3.0 (localeCompare ordering) for the same manifest.
    assert.equal(computeMerkleRoot(manifest), "c311bdef71254c0af68a0ec026ea899ef1a230baa7fc47170d0da7a3b6a8240c");
  });
});
