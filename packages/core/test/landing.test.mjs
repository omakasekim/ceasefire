import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { GatekeeperMesh, SandboxEnvironment, isPrivateOrReservedHost } from "../src/index.js";

/** Runs with `root`, the sandbox, and `out`, a folder beside it with a subfolder `a`. */
async function withFolders(run) {
  const top = await realpath(await mkdtemp(join(tmpdir(), "ceasefire-landing-")));
  const root = join(top, "root");
  const out = join(top, "out");
  await mkdir(join(root, "b"), { recursive: true });
  await mkdir(join(out, "a"), { recursive: true });
  try {
    await run({ top, root, out, sandbox: new SandboxEnvironment({ allowedRoots: [root] }) });
  } finally {
    await rm(top, { recursive: true, force: true });
  }
}

const posixOnly = { skip: process.platform === "win32" && "Windows resolves '..' before links" };

describe("Where a write lands", () => {
  it("treats '..' after a link as the parent of what the link leads to", posixOnly, async () => {
    await withFolders(async ({ root, out, sandbox }) => {
      await symlink(join(out, "a"), join(root, "link"));
      const path = `${root}/link/../escaped`;
      assert.throws(() => sandbox.validateRealPath(path), /symlink escape violation/);
      await writeFile(path, "x");
      assert.deepEqual((await readdir(out)).sort(), ["a", "escaped"], "the system does write there");
    });
  });

  it("resolves a dangling link from the real folder it is in", posixOnly, async () => {
    await withFolders(async ({ root, out, sandbox }) => {
      await symlink("../escaped", join(out, "a", "dangling"));
      await symlink(join(out, "a"), join(root, "link"));
      const path = join(root, "link", "dangling");
      assert.throws(() => sandbox.validateRealPath(path), /symlink escape violation/);
      await writeFile(path, "x");
      assert.deepEqual((await readdir(out)).sort(), ["a", "escaped"]);
    });
  });

  it("still accepts links and new files that stay inside", posixOnly, async () => {
    await withFolders(async ({ top, root, sandbox }) => {
      await symlink("b", join(root, "inner"));
      await symlink("../b/new", join(root, "b", "dangling"));
      assert.equal(sandbox.validateRealPath(`${root}/inner/../c/file`), join(root, "c", "file"));
      assert.equal(sandbox.validateRealPath(join(root, "inner", "dangling")), join(root, "b", "new"));
      // A root that does not exist yet, named through a link.
      await symlink(top, join(top, "alias"));
      const later = new SandboxEnvironment({ allowedRoots: [join(top, "alias", "later")] });
      assert.equal(later.validateRealPath(join(top, "alias", "later", "x")), join(top, "later", "x"));
    });
  });

  it("gives up on link loops", posixOnly, async () => {
    await withFolders(async ({ root, sandbox }) => {
      await symlink("two", join(root, "one"));
      await symlink("one", join(root, "two"));
      assert.throws(() => sandbox.validateRealPath(join(root, "one", "x")), /too many symlink hops/);
    });
  });
});

describe("Hosts, variables and proposals", () => {
  it("refuses text that a URL would read as another host", () => {
    const open = new SandboxEnvironment({ allowOutboundNetwork: true });
    const listed = new SandboxEnvironment({ allowOutboundNetwork: true, blockPrivateEgress: false, allowedEgressHosts: ["*.example.com"] });
    for (const host of ["127.0.0.1/", "user@127.0.0.1", "127.0.0.1?x", "127.0.0.1#x", "127.0.0.1\\x", "2606:4700::1111%@127.0.0.1"]) {
      assert.equal(new URL(`http://${host}`).hostname, "127.0.0.1", host);
      assert.throws(() => open.validateNetworkEgress(host), /malformed destination host/, host);
      assert.equal(isPrivateOrReservedHost(host), true, host);
    }
    for (const host of ["evil.test/.example.com", "evil.test#.example.com", "evil.test?.example.com", "evil.test\\.example.com"]) {
      assert.throws(() => listed.validateNetworkEgress(host), /malformed destination host/, host);
    }
    assert.doesNotThrow(() => listed.validateNetworkEgress("api.example.com"));
  });

  it("removes further variables that run code in bash, Python, Perl, Java and glibc", () => {
    const risky = ["SHELLOPTS", "PS4", "PYTHONUSERBASE", "PERLLIB", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "GCONV_PATH"];
    const env = Object.fromEntries([...risky, "PATH", "HOME"].map((key) => [key, "x"]));
    assert.deepEqual(Object.keys(new SandboxEnvironment().sanitizeEnvironment(env)), ["PATH", "HOME"]);
  });

  it("leaves no action to approve when the ledger cannot record its parameters", () => {
    const mesh = new GatekeeperMesh();
    assert.throws(() => mesh.proposeAction("pay", { amount: 1n }, () => "ok"), TypeError);
    assert.deepEqual(mesh.getPendingActions(), []);
    assert.equal(mesh.exportAuditTrail().length, 0);
  });
});
