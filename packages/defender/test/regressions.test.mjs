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
