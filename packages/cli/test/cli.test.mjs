import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, symlinkSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BIN = new URL("../bin/agent-killcam.js", import.meta.url).pathname;
const FIX = new URL("../../../research/phase5/fixtures/", import.meta.url).pathname;
const run = (args, opts = {}) => spawnSync("node", [BIN, ...args],
  { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" }, ...opts });
const fixture = (n) => JSON.parse(readFileSync(join(FIX, n), "utf8"));
const tmp = () => mkdtempSync(join(tmpdir(), "killcam-"));
function writeConfig(dir, name, config) {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(config, null, 2));
  return p;
}

test("help documents exit codes, offline default, watermark lock", () => {
  const r = run(["--help"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Exit codes:/);
  assert.match(r.stdout, /fully offline/);
  assert.match(r.stdout, /cannot be disabled/);
});

test("clean fixture exits 0, tier2 exits 1, tier0 exits 2", () => {
  const d = tmp();
  const clean = writeConfig(d, "mcp.json", fixture("12-clean-hardened.json").config);
  assert.equal(run(["scan", clean]).status, 0);
  const t2 = writeConfig(d, "t2.json", fixture("06-unpinned-npx.json").config);
  const r2 = run(["scan", t2]);
  assert.equal(r2.status, 1);
  assert.match(r2.stdout, /unpinned_npx/);
  assert.match(r2.stdout, /registry: offline/);
  const t0 = writeConfig(d, "t0.json", fixture("04-plaintext-secret.json").config);
  const r0 = run(["scan", t0]);
  assert.equal(r0.status, 2);
  assert.match(r0.stdout, /plaintext_secret_env/);
});

test("secret values never echoed in text/json/sarif/fix output", () => {
  const d = tmp();
  const cfg = fixture("04-plaintext-secret.json").config;
  const secret = JSON.stringify(cfg).match(/FIXTURE[^"]*secret[^"]*/i)?.[0];
  const p = writeConfig(d, "mcp.json", cfg);
  for (const args of [["scan", p], ["scan", p, "--json"], ["scan", p, "--sarif"],
                      ["scan", p, "--fix"], ["scan", p, "--fix", "--json"]]) {
    const r = run(args);
    if (secret) assert.ok(!r.stdout.includes(secret), args.join(" "));
    assert.ok(!/sk-[A-Za-z0-9]{10,}/.test(r.stdout), args.join(" "));
  }
});

test("--json report shape + exit code field", () => {
  const d = tmp();
  const p = writeConfig(d, "mcp.json", fixture("05-wildcard-auto-approve.json").config);
  const r = run(["scan", p, "--json"]);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.tool, "agent-killcam");
  assert.equal(doc.exitCode, r.status);
  assert.equal(doc.files[0].registry, "offline-unknown");
  assert.ok(doc.files[0].findings.some((f) => f.rule === "wildcard_auto_approve"));
});

test("--sarif is SARIF 2.1.0 with rules + results", () => {
  const d = tmp();
  const p = writeConfig(d, "mcp.json", fixture("06-unpinned-npx.json").config);
  const r = run(["scan", p, "--sarif"]);
  assert.equal(r.status, 1);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.version, "2.1.0");
  const run0 = doc.runs[0];
  assert.equal(run0.tool.driver.name, "agent-killcam");
  assert.ok(run0.tool.driver.rules.some((x) => x.id === "unpinned_npx"));
  assert.ok(run0.results.length >= 1);
  assert.equal(run0.results[0].level, "warning");
  assert.ok(run0.results[0].locations[0].physicalLocation.artifactLocation.uri);
});

test("--fix shows diff + manual actions; --write applies and rescans cleaner", () => {
  const d = tmp();
  const p = writeConfig(d, "mcp.json", fixture("05-wildcard-auto-approve.json").config);
  const r = run(["scan", p, "--fix"]);
  assert.match(r.stdout, /fix: \d+ change/);
  const w = run(["scan", p, "--fix", "--write"]);
  assert.match(w.stdout, /\[written\]/);
  const after = JSON.parse(readFileSync(p, "utf8"));
  assert.ok(!JSON.stringify(after).includes('"*"'), "wildcard removed");
  const rescan = run(["scan", p, "--json"]);
  const doc = JSON.parse(rescan.stdout);
  assert.ok(!doc.files[0].findings.some((f) => f.rule === "wildcard_auto_approve"));
});

test("--replay ANSI terminal trace with watermark, 47B -> 0B, benign 200", () => {
  const d = tmp();
  const p = writeConfig(d, "mcp.json", fixture("11-trifecta-capable.json").config);
  const r = run(["scan", p, "--replay"]);
  assert.match(r.stdout, /SYNTHETIC HONEYPOT REPLAY/);
  assert.match(r.stdout, /deterministic_replay/);
  assert.match(r.stdout, /47B -> 0B/);
  assert.match(r.stdout, /benign HTTP 200/);
  assert.match(r.stdout, /approval-unknown/);
  assert.ok(!r.stdout.includes("\x1b["), "NO_COLOR honoured");
});

test("no flag disables watermark; unknown flags exit 3", () => {
  for (const flag of ["--no-watermark", "--watermark=false", "--live", "--bogus"]) {
    const r = run(["scan", ".", flag]);
    assert.equal(r.status, 3, flag);
    assert.match(r.stderr, /unknown flag/);
  }
});

test("stdin scan via -", () => {
  const input = JSON.stringify(fixture("06-unpinned-npx.json").config);
  const r = run(["scan", "-", "--json"], { input });
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(r.stdout).files[0].path, "-");
  const w = run(["scan", "-", "--fix", "--write"], { input });
  assert.equal(w.status, 3);
});

test("directory scan finds config names, skips node_modules + symlinks", () => {
  const d = tmp();
  writeConfig(d, "mcp.json", fixture("06-unpinned-npx.json").config);
  writeFileSync(join(d, "CLAUDE.md"), "# rules\nBe helpful.\n");
  mkdirSync(join(d, "node_modules"));
  writeConfig(join(d, "node_modules"), "mcp.json", fixture("04-plaintext-secret.json").config);
  const outside = tmp();
  const secret = writeConfig(outside, "mcp.json", fixture("04-plaintext-secret.json").config);
  symlinkSync(secret, join(d, "linked.json"));
  symlinkSync(outside, join(d, "linked-dir"));
  const r = run(["scan", d, "--json"]);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.files.length, 2, JSON.stringify(doc.files.map((f) => f.path)));
  assert.equal(r.status, 1, "tier0 behind symlink/node_modules must not be scanned");
});

test("explicit symlink path refused exit 3; missing path exit 3", () => {
  const d = tmp();
  const real = writeConfig(d, "mcp.json", fixture("12-clean-hardened.json").config);
  const link = join(d, "link.json");
  symlinkSync(real, link);
  assert.equal(run(["scan", link]).status, 3);
  assert.equal(run(["scan", join(d, "nope.json")]).status, 3);
});

test("all 14 fixtures scan without crash, exit in {0,1,2}", () => {
  const d = tmp();
  for (const name of ["01-curl-pipe-shell", "02-dangling-npm", "03-mutable-remote-import",
    "04-plaintext-secret", "05-wildcard-auto-approve", "06-unpinned-npx", "07-uvx-range",
    "08-floating-git-ref", "09-broad-env", "10-plaintext-http", "11-trifecta-capable",
    "12-clean-hardened", "13-fp-trap-placeholder", "14-fp-trap-slug-multiserver"]) {
    const f = fixture(`${name}.json`);
    const body = f.config ? JSON.stringify(f.config) : (f.rulefile ?? "");
    const p = join(d, f.config ? "mcp.json" : "CLAUDE.md");
    writeFileSync(p, body);
    const r = run(["scan", p, "--json"]);
    assert.ok([0, 1, 2].includes(r.status), `${name}: ${r.status} ${r.stderr}`);
    JSON.parse(r.stdout);
    const rp = run(["scan", p, "--replay"]);
    assert.ok(rp.stdout.includes("SYNTHETIC HONEYPOT REPLAY"), name);
  }
});

test("version", () => {
  const r = run(["--version"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /agent-killcam \d+\.\d+\.\d+/);
});
