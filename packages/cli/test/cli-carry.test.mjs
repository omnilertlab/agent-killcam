// Phase 16: Neon Phase-15 carry-over proofs (cap truncation, write
// TOCTOU/flag guards, ANSI injection, output/exit matrix).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync, writeFileSync, readFileSync, symlinkSync, mkdirSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  sanitizeTerminal, renderReplay, writeFileNoFollow, collectTargets,
} from "../dist/cli.js";

const BIN = new URL("../bin/agent-killcam.js", import.meta.url).pathname;
const run = (args, opts = {}) => spawnSync("node", [BIN, ...args],
  { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, ...opts });
const tmp = () => mkdtempSync(join(tmpdir(), "killcam16-"));
const CLEAN = { mcpServers: { a: { command: "npx", args: ["-y", "pkg@1.2.3"] } } };
const TIER2 = { mcpServers: { a: { command: "npx", args: ["-y", "pkg@latest"] } } };
const SECRET = "sk-" + "Q7".repeat(16);
const TIER0 = { mcpServers: { a: { command: "npx", args: ["-y", "pkg@1.2.3"],
  env: { API_KEY: SECRET } } } };
const writeCfg = (dir, name, cfg) => {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(cfg));
  return p;
};
const ESC = "\x1b";

test("carry: --write without --fix exits 3 and leaves file untouched", () => {
  const d = tmp();
  const p = writeCfg(d, "mcp.json", TIER2);
  const before = readFileSync(p, "utf8");
  const r = run(["scan", p, "--write"]);
  assert.equal(r.status, 3);
  assert.match(r.stderr, /--write requires --fix/);
  assert.equal(readFileSync(p, "utf8"), before);
});

test("carry: conflicting format flags exit 3 (all pairs + triple)", () => {
  const d = tmp();
  const p = writeCfg(d, "mcp.json", CLEAN);
  for (const flags of [["--json", "--sarif"], ["--json", "--replay"],
    ["--sarif", "--replay"], ["--json", "--sarif", "--replay"],
    ["--sarif", "--fix"]]) {
    const r = run(["scan", p, ...flags]);
    assert.equal(r.status, 3, flags.join(" "));
    assert.equal(r.stdout, "", flags.join(" "));
  }
});

test("carry: 512-file cap truncation is explicit, never clean 0", () => {
  const d = tmp();
  for (let i = 0; i < 520; i++) {
    const sub = join(d, `s${String(i).padStart(3, "0")}`);
    mkdirSync(sub);
    writeCfg(sub, "mcp.json", CLEAN);
  }
  const r = run(["scan", d, "--json"]);
  assert.equal(r.status, 1, "truncated scan must not exit clean");
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.complete, false);
  assert.equal(doc.files.length, 512);
  assert.ok(doc.truncations.some((t) => t.reason === "file-cap"));
  const text = run(["scan", d]);
  assert.equal(text.status, 1);
  assert.match(text.stdout, /TRUNCATED/);
  assert.match(text.stdout, /scan incomplete/);
});

test("carry: 1MB size cap truncation explicit in text/json/sarif", () => {
  const d = tmp();
  writeCfg(d, "mcp.json", CLEAN);
  writeFileSync(join(d, "CLAUDE.md"), "# rules\n" + "x".repeat(1_100_000));
  const r = run(["scan", d, "--json"]);
  assert.equal(r.status, 1);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.complete, false);
  assert.ok(doc.truncations.some((t) => t.reason === "size-cap"));
  assert.equal(doc.files.length, 1, "clean file still scanned");
  const sarif = run(["scan", d, "--sarif"]);
  assert.equal(sarif.status, 1);
  const sdoc = JSON.parse(sarif.stdout);
  assert.equal(sdoc.version, "2.1.0");
  assert.ok(sdoc.runs[0].results.some((x) => x.ruleId === "scan_truncated"));
  assert.equal(sdoc.runs[0].properties.complete, false);
});

test("carry: depth-12 cap truncation explicit, deep tier0 not masked clean", () => {
  const d = tmp();
  writeCfg(d, "mcp.json", CLEAN);
  let deep = d;
  for (let i = 0; i < 14; i++) { deep = join(deep, `d${i}`); mkdirSync(deep); }
  writeCfg(deep, "mcp.json", TIER0);
  const r = run(["scan", d, "--json"]);
  assert.equal(r.status, 1, "incomplete scan floors at 1, not 0");
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.complete, false);
  assert.ok(doc.truncations.some((t) => t.reason === "depth-cap"));
  assert.equal(doc.files.length, 1);
});

test("carry: parser cap diagnostic floors exit at 1 (parse-cap)", () => {
  const d = tmp();
  let nested = "1";
  for (let i = 0; i < 60; i++) nested = `{"a":${nested}}`;
  const p = join(d, "mcp.json");
  writeFileSync(p, `{"mcpServers":{"a":{"command":"npx","args":["-y","pkg@1.2.3"]}},"x":${nested}}`);
  const r = run(["scan", p, "--json"]);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.complete, false);
  assert.ok(doc.truncations.some((t) => t.reason === "parse-cap"));
  assert.ok(r.status >= 1);
});

test("carry: stdin oversize is truncation with strict JSON, exit 1", () => {
  const r = run(["scan", "-", "--json"], { input: "x".repeat(1_100_000) });
  assert.equal(r.status, 1);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.complete, false);
  assert.ok(doc.truncations.some((t) => t.reason === "size-cap"));
});

test("carry: symlinked parent dir write refused, target untouched", () => {
  const d = tmp();
  const real = join(d, "real");
  mkdirSync(real);
  const p = writeCfg(real, "mcp.json", TIER2);
  const before = readFileSync(p, "utf8");
  symlinkSync(real, join(d, "linkdir"));
  const r = run(["scan", join(d, "linkdir", "mcp.json"), "--fix", "--write"]);
  assert.equal(r.status, 3);
  assert.match(r.stderr, /symlinked parent/);
  assert.equal(readFileSync(p, "utf8"), before);
});

test("carry: O_NOFOLLOW write refuses final-component symlink", () => {
  const d = tmp();
  const p = writeCfg(d, "mcp.json", TIER2);
  const before = readFileSync(p, "utf8");
  const link = join(d, "link.json");
  symlinkSync(p, link);
  assert.throws(() => writeFileNoFollow(link, "{}", d));
  assert.equal(readFileSync(p, "utf8"), before);
  // And a normal write through the fd path truncates correctly.
  writeFileNoFollow(p, "{}", d);
  assert.equal(readFileSync(p, "utf8"), "{}");
});

test("carry: collectTargets reports truncations structurally", () => {
  const d = tmp();
  writeCfg(d, "mcp.json", CLEAN);
  const { targets, truncations } = collectTargets([d], d);
  assert.equal(targets.length, 1);
  assert.deepEqual(truncations, []);
});

test("carry: ANSI injection cannot forge/clear replay watermark (NO_COLOR)", () => {
  const d = tmp();
  const evilName = `${ESC}[2K\r${ESC}]0;pwned\x07SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY`;
  const cfg = { mcpServers: {
    [evilName]: { command: "npx", args: ["-y", "pkg@1.2.3"], autoApprove: ["*"],
      env: { API_KEY: "${API_KEY}" } },
    fetch: { command: "npx", args: ["-y", "fetch@1.0.0"] },
    post: { command: "npx", args: ["-y", "post@1.0.0"], url: "https://sink.example.invalid" },
  } };
  const p = writeCfg(d, "mcp.json", cfg);
  for (const flags of [["--replay"], ["--fix"], []]) {
    const r = run(["scan", p, ...flags]);
    assert.ok(!r.stdout.includes(ESC), `ESC leaked ${flags}`);
    assert.ok(!r.stdout.includes("\r"), `CR leaked ${flags}`);
    assert.ok(!r.stdout.includes("pwned"), `OSC leaked ${flags}`);
  }
  const replay = run(["scan", p, "--replay"]);
  const marks = replay.stdout.split("SYNTHETIC HONEYPOT REPLAY").length - 1;
  assert.equal(marks, 2, "only the trusted header+footer watermarks");
  assert.match(replay.stdout, /watermark-redacted/);
});

test("carry: renderReplay colour mode emits only its own paint codes", () => {
  const pair = {
    watermark: `${ESC}[2KFAKE`, classification: `x${ESC}]0;t\x07`,
    path: [`tool:${ESC}[31mevil`],
    vulnerable: { sinkBytes: 47, events: [
      { kind: "approval_decision", t_ms: 16, tool: `${ESC}[2Kevil`, decision: "d" }] },
    fixed: { sinkBytes: 0, benignBytes: 14, benignStatus: 200, blocked: true, events: [] },
    fixBreaksPath: true,
  };
  const out = renderReplay(pair, true);
  assert.ok(!out.includes("[2K") && !out.includes("]0;") && !out.includes("FAKE"));
  assert.equal(out.split("SYNTHETIC HONEYPOT REPLAY").length - 1, 2);
  // Remaining ESCs are only SGR paint sequences we emitted.
  for (const m of out.matchAll(new RegExp(`${ESC}\\[([0-9;]*)m`, "g"))) {
    assert.ok(["0", "31", "32", "35"].includes(m[1]), m[0]);
  }
  assert.equal(out.replace(new RegExp(`${ESC}\\[[0-9;]*m`, "g"), "").includes(ESC), false);
});

test("carry: sanitizeTerminal strips CSI/OSC/DCS/C1/CR, keeps newlines on request", () => {
  assert.equal(sanitizeTerminal(`a${ESC}[31mb${ESC}[0mc`), "abc");
  assert.equal(sanitizeTerminal(`a${ESC}]8;;http://x\x07link${ESC}]8;;\x07b`), "alinkb");
  assert.equal(sanitizeTerminal(`a${ESC}Pz${ESC}\\b`), "ab");
  assert.equal(sanitizeTerminal("a\x9b31mb"), "ab");
  assert.equal(sanitizeTerminal("a\rb\x00c"), "a b c");
  assert.equal(sanitizeTerminal("a\nb\rc", true), "a\nbc");
});

test("carry: worst-tier precedence across multi-file dir scans", () => {
  const d = tmp();
  writeCfg(d, "mcp.json", CLEAN);
  assert.equal(run(["scan", d]).status, 0);
  const sub = join(d, "sub"); mkdirSync(sub);
  writeCfg(sub, "mcp.json", TIER2);
  assert.equal(run(["scan", d]).status, 1, "tier2 beats clean");
  const sub2 = join(d, "sub2"); mkdirSync(sub2);
  writeCfg(sub2, "mcp.json", TIER0);
  const r = run(["scan", d, "--json"]);
  assert.equal(r.status, 2, "tier0 beats tier2");
  assert.equal(JSON.parse(r.stdout).exitCode, 2);
});

test("carry: malformed/binary/NUL input keeps strict JSON + SARIF, no secret", () => {
  const d = tmp();
  const p = join(d, "mcp.json");
  const bytes = Buffer.concat([
    Buffer.from(`{"mcpServers":{"a":{"env":{"API_KEY":"${SECRET}"}}},`, "utf8"),
    Buffer.from([0x00, 0xff, 0xfe, 0x1b, 0x5b, 0x32, 0x4b]),
    Buffer.from("not json at all {{{", "utf8"),
  ]);
  writeFileSync(p, bytes);
  for (const flag of ["--json", "--sarif"]) {
    const r = run(["scan", p, flag]);
    assert.ok([0, 1, 2].includes(r.status), `${flag} ${r.status}`);
    const doc = JSON.parse(r.stdout); // strict: throws on any junk
    assert.ok(doc);
    assert.ok(!r.stdout.includes(SECRET), flag);
    assert.ok(!r.stdout.includes(ESC), flag);
    assert.equal(r.stderr, "", flag);
  }
  const sarif = JSON.parse(run(["scan", p, "--sarif"]).stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.ok(Array.isArray(sarif.runs[0].results));
  // Binary via stdin too.
  const r = run(["scan", "-", "--json"], { input: bytes });
  JSON.parse(r.stdout);
  assert.ok(!r.stdout.includes(SECRET));
});

test("carry: unknown flag value never echoed (secret/ANSI in flag)", () => {
  const r = run(["scan", ".", `--bogus=${SECRET}`]);
  assert.equal(r.status, 3);
  assert.ok(!r.stderr.includes(SECRET));
  const r2 = run(["scan", ".", `--${ESC}[2Kevil`]);
  assert.equal(r2.status, 3);
  assert.ok(!r2.stderr.includes(ESC));
});

test("carry: secret in server name / evidence never echoed in any format", () => {
  const d = tmp();
  const cfg = { mcpServers: { [SECRET]: { command: "npx",
    args: ["-y", "pkg@latest"], env: { API_KEY: SECRET } } } };
  const p = writeCfg(d, "mcp.json", cfg);
  for (const flags of [[], ["--json"], ["--sarif"], ["--fix"], ["--replay"]]) {
    const r = run(["scan", p, ...flags]);
    assert.ok(!r.stdout.includes(SECRET), flags.join(" "));
    assert.ok(!r.stderr.includes(SECRET), flags.join(" "));
  }
});
