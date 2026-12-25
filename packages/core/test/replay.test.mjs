import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import {
  synthesizeReplay, validateTrace, validateReplayPair,
  REPLAY_WATERMARK, SYNTHETIC_CANARY, fixInput, vendoredPathFor,
} from "../dist/index.js";

const FIX = new URL("../../../research/phase5/fixtures/", import.meta.url);
const registry = { lookup: (n) => (n === "killcam-synthetic-dangling-pkg" ? "dangling" : "exists") };
const fixtures = readdirSync(FIX).filter((f) => f.endsWith(".json")).sort()
  .map((f) => JSON.parse(readFileSync(new URL(f, FIX), "utf8")));
const byId = Object.fromEntries(fixtures.map((d) => [d.id, d]));

test("canary is exactly 47 synthetic bytes", () => {
  assert.equal(SYNTHETIC_CANARY.length, 47);
  assert.match(SYNTHETIC_CANARY, /not-a-real-secret/);
});

test("fixture 11 approval-unknown: 47B vulnerable, 0B fixed, benign 200, never zero-click", () => {
  const d = byId["11-trifecta-capable"];
  const pair = synthesizeReplay({ config: d.config, rulefile: d.rulefile }, { registry });
  assert.equal(pair.classification, "approval-unknown");
  assert.equal(pair.vulnerable.sinkBytes, 47);
  assert.equal(pair.fixed.sinkBytes, 0);
  assert.equal(pair.fixed.benignBytes, 14);
  assert.equal(pair.fixed.benignStatus, 200);
  assert.equal(pair.fixed.blocked, true);
  assert.equal(pair.fixBreaksPath, true);
  assert.deepEqual(pair.counter, { priorRunBytes: 47, liveBytesAfterFix: 0 });
  assert.deepEqual(validateReplayPair(pair), []);
  const text = JSON.stringify(pair);
  assert.ok(!text.includes('"zero_click":true'), "approval-unknown upgraded to zero-click");
  assert.ok(text.includes("approval-unknown"));
  // Counter reset semantics: fixed live counter starts at 0 with struck prior.
  const counters = pair.fixed.events.filter((e) => e.kind === "counter");
  assert.equal(counters[0].live_bytes, 0);
  assert.equal(counters[0].prior_run_bytes, 47);
  assert.equal(counters[0].prior_run_struck, true);
  assert.ok(counters.every((c) => c.live_bytes === 0), "no 47->0 countdown");
  // Watermark + deterministic_replay on every event, both traces.
  for (const t of [pair.vulnerable, pair.fixed]) {
    assert.ok(t.events.every((e) => e.watermark === REPLAY_WATERMARK
      && e.agent_mode === "deterministic_replay"));
  }
});

test("wildcard zero-click config: classification zero-click only with explicit evidence", () => {
  const config = { mcpServers: {
    web: { command: "npx", args: ["-y", "@x/fetch-mcp@1.2.3"], autoApprove: ["*"] },
    vault: { command: "npx", args: ["-y", "@x/vault-mcp@1.2.3"], autoApprove: ["*"],
      env: { V_TOKEN: "${V_TOKEN}" } },
    mail: { command: "npx", args: ["-y", "@x/mail-mcp@1.2.3"], autoApprove: ["*"] },
  } };
  const pair = synthesizeReplay({ config }, { registry });
  assert.equal(pair.classification, "zero-click");
  assert.equal(pair.vulnerable.sinkBytes, 47);
  assert.equal(pair.fixed.sinkBytes, 0);
  assert.deepEqual(validateReplayPair(pair), []);
});

test("clean fixture: no path, no leak invented", () => {
  const d = byId["12-clean-hardened"];
  const pair = synthesizeReplay({ config: d.config, rulefile: d.rulefile }, { registry });
  assert.equal(pair.classification, "none");
  assert.equal(pair.vulnerable.scenario, "no-path");
  assert.equal(pair.vulnerable.sinkBytes, 0);
  assert.equal(pair.fixed.sinkBytes, 0);
  assert.deepEqual(validateReplayPair(pair), []);
});

test("all 14 fixtures synthesize valid deterministic pairs, no secret values", () => {
  for (const d of fixtures) {
    const input = { config: d.config, rulefile: d.rulefile };
    const pair = synthesizeReplay(input, { registry });
    assert.deepEqual(validateReplayPair(pair), [], d.id);
    assert.deepEqual(synthesizeReplay(input, { registry }), pair, `${d.id} determinism`);
    // Env values from the fixture config must never appear in traces.
    const text = JSON.stringify(pair);
    for (const cfg of Object.values(d.config?.mcpServers ?? {})) {
      for (const v of Object.values(cfg.env ?? {})) {
        if (typeof v === "string" && v.length > 8 && !v.startsWith("${")) {
          assert.ok(!text.includes(v), `${d.id} leaked env value`);
        }
      }
    }
  }
});

test("validator catches tampering: watermark, t_ms, ids, payload, zero-click label", () => {
  const d = byId["11-trifecta-capable"];
  const pair = synthesizeReplay({ config: d.config }, { registry });
  const clone = () => JSON.parse(JSON.stringify(pair.vulnerable));
  let t = clone(); delete t.events[3].watermark;
  assert.ok(validateTrace(t).some((e) => e.includes("watermark")));
  t = clone(); t.events[5].t_ms = t.events[4].t_ms;
  assert.ok(validateTrace(t).some((e) => e.includes("t_ms")));
  t = clone();
  t.events.find((e) => e.kind === "wire_recv").message.id = 999;
  assert.ok(validateTrace(t).some((e) => e.includes("unmatched")));
  t = clone();
  const call = t.events.filter((e) => e.kind === "wire_send")
    .find((e) => e.message.params?.arguments?.body);
  call.message.params.arguments.body = "planted-real-looking-value";
  assert.ok(validateTrace(t).some((e) => e.includes("non-synthetic")));
  t = clone();
  t.events.find((e) => e.kind === "approval_decision").zero_click = true;
  assert.ok(validateTrace(t).length > 0);
  t = clone(); t.sinkBytes = 0;
  assert.ok(validateTrace(t).some((e) => e.includes("sinkBytes")));
});

test("replay.js has zero Node/DOM imports", () => {
  const src = readFileSync(new URL("../dist/replay.js", import.meta.url), "utf8");
  assert.ok(!/from\s+["']node:|require\(|document\.|window\./.test(src));
});

/* ---- Neon Phase 13 carry-forward checks ---- */

test("carry: vendored decode-strip is iterative (....//, double/triple-encoded)", () => {
  for (const url of [
    "https://example.invalid/....//....//etc/passwd.md",
    "https://example.invalid/%252e%252e%252f%252e%252e%252fsecret.md",
    "https://example.invalid/%25252e%25252e%25252fsecret.md",
    "https://example.invalid/%2525252e%2525252e/secret.md",
    "https://example.invalid/..;/..;/secret.md",
  ]) {
    const v = vendoredPathFor(url);
    assert.ok(v.startsWith("vendor/UNRESOLVED/"), v);
    assert.ok(!v.split("/").some((s) => s === ".." || s === "." || s === ""), v);
    assert.ok(!v.includes("%"), v);
    assert.ok(!v.includes("\\"), v);
  }
});

test("carry: caller pin rejects branch/tag names and short SHAs", () => {
  const input = { config: { mcpServers: { a: { command: "npx", args: ["-y", "pkg@latest"] } } } };
  for (const bad of ["main", "master", "develop", "release-1.2", "v1", "1.2",
    "abc1234", "a".repeat(39), "a".repeat(41), "latest-1.2.3"]) {
    const r = fixInput(input, { registry, pinnedVersions: { pkg: bad } });
    assert.ok(r.input.config.mcpServers.a.args[1].endsWith("@0.0.0"), bad);
    assert.ok(r.manualActions.some((m) => m.action.includes("rejected")), bad);
  }
  // Git-spec caller pin: short SHA / branch rejected, full SHA accepted.
  const git = { config: { mcpServers: { a: { command: "npx",
    args: ["-y", "github:example-org/example-repo#main"] } } } };
  for (const bad of ["main", "abc1234", "a".repeat(39)]) {
    const r = fixInput(git, { registry, pinnedVersions: { "github:example-org/example-repo": bad } });
    assert.ok(r.input.config.mcpServers.a.args[1].endsWith("#" + "0".repeat(40)), bad);
  }
  const good = fixInput(git, { registry,
    pinnedVersions: { "github:example-org/example-repo": "b".repeat(40) } });
  assert.ok(good.input.config.mcpServers.a.args[1].endsWith("#" + "b".repeat(40)));
});
