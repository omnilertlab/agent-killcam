import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { analyze, analyzeAsync, parseSpec } from "../dist/index.js";

const FIX = new URL("../../../research/phase5/fixtures/", import.meta.url);
const registry = { lookup: (n) => (n === "killcam-synthetic-dangling-pkg" ? "dangling" : "exists") };

for (const file of readdirSync(FIX).filter((f) => f.endsWith(".json")).sort()) {
  const d = JSON.parse(readFileSync(new URL(file, FIX), "utf8"));
  test(`fixture ${d.id} exact tier/rule`, () => {
    const r = analyze({ config: d.config, rulefile: d.rulefile }, { registry });
    if (d.expected.tier === "capable-approval-unknown") {
      assert.equal(r.tier, "clean"); assert.equal(r.trifectaCapable, true);
      assert.ok(!r.findings.some((f) => f.rule === "lethal_trifecta_zero_click"));
    } else assert.equal(r.tier, d.expected.tier, JSON.stringify(r.findings));
    if (d.expected.rule !== "none") assert.ok(r.findings.some((f) => f.rule === d.expected.rule));
    else assert.equal(r.findings.filter((f) => f.tier < 3).length, 0);
  });
  test(`fixture ${d.id} fix clears`, () => {
    const fix = d.fix ?? {};
    if (!("config" in fix) && !("rulefile" in fix)) return;
    const r = analyze({ config: fix.config, rulefile: fix.rulefile }, { registry });
    assert.ok(!r.findings.some((f) => f.rule === d.expected.rule && d.expected.rule !== "none"));
    assert.ok(!r.findings.some((f) => f.rule === "lethal_trifecta_zero_click"));
  });
}

test("deterministic: identical input, identical output", () => {
  const input = { config: { mcpServers: { a: { command: "npx", args: ["-y", "some-pkg@latest"], autoApprove: ["*"] } } } };
  assert.deepEqual(analyze(input, { registry }), analyze(input, { registry }));
});

test("no registry injected: dangling never claimed, unpinned still fires", () => {
  const r = analyze({ config: { mcpServers: { a: { command: "npx", args: ["-y", "killcam-synthetic-dangling-pkg"] } } } });
  assert.ok(!r.findings.some((f) => f.rule === "dangling_npm_claimable"));
  assert.ok(r.findings.some((f) => f.rule === "unpinned_npx"));
});

test("async registry injection", async () => {
  const r = await analyzeAsync(
    { config: { mcpServers: { a: { command: "npx", args: ["-y", "killcam-synthetic-dangling-pkg@1.0.0"] } } } },
    { lookup: async () => "dangling" });
  assert.equal(r.tier, "tier0");
});

test("parseSpec pins", () => {
  assert.equal(parseSpec("@scope/pkg@1.2.3").pin, "exact");
  assert.equal(parseSpec("pkg@latest").pin, "latest");
  assert.equal(parseSpec("pkg@^1.0.0").pin, "range");
  assert.equal(parseSpec("pkg").pin, "none");
  assert.equal(parseSpec("github:a/b").pin, "git");
});

test("core has zero Node/DOM imports", () => {
  for (const f of ["index.js", "rules.js", "types.js"]) {
    const src = readFileSync(new URL(`../dist/${f}`, import.meta.url), "utf8");
    assert.ok(!/from\s+["']node:|require\(|document\.|window\./.test(src), f);
  }
});
