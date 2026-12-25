// Phase 33: clean-room npm pack smoke. Stage -> pack tarball -> extract to
// an empty dir with no monorepo around it -> run the bin offline.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const run = (cmd, args, cwd) =>
  execFileSync(cmd, args, { cwd, encoding: "utf8", env: { ...process.env, npm_config_audit: "false" } });

test("staged package packs and runs clean-room offline", () => {
  const tmp = mkdtempSync(join(tmpdir(), "killcam-release-"));
  const stage = join(tmp, "release", "agent-killcam");
  run("node", [join(root, "scripts/stage-release.mjs"), stage], root);
  const verify = run("node", [join(root, "scripts/verify-release.mjs"), stage], root);
  assert.match(verify, /verify-release: PASS/);

  const packOut = run("npm", ["pack", "--json"], stage);
  const [{ filename, files }] = JSON.parse(packOut.slice(packOut.indexOf("[")));
  const names = files.map((f) => f.path);
  assert.ok(names.includes("bin/agent-killcam.js"));
  assert.ok(names.some((n) => n.startsWith("vendor/core/")));
  assert.ok(!names.some((n) => /research|gates|STATE|test/.test(n)), names.join(","));
  // Neon 35 carry: hero binaries never enter the published tarball.
  assert.ok(!names.some((n) => /assets|\.(webp|gif|mp4)$/.test(n)), names.join(","));

  const clean = join(tmp, "clean");
  execFileSync("mkdir", ["-p", clean]);
  run("tar", ["-xzf", join(stage, filename), "-C", clean], tmp);
  const bin = join(clean, "package/bin/agent-killcam.js");
  assert.ok(existsSync(bin));
  const help = run("node", [bin, "--help"], clean);
  assert.match(help, /agent-killcam/);

  writeFileSync(join(clean, ".mcp.json"), JSON.stringify({
    mcpServers: { demo: { command: "npx", args: ["-y", "demo-mcp@latest"] } },
  }));
  let code = 0, out = "";
  try { out = run("node", [bin, "scan", ".mcp.json"], clean); }
  catch (e) { code = e.status; out = e.stdout ?? ""; }
  assert.equal(code, 1, `tier2 mutable default must exit 1, got ${code}: ${out}`);

  writeFileSync(join(clean, "clean.json"), JSON.stringify({
    mcpServers: { demo: { command: "npx", args: ["-y", "demo-mcp@1.2.3"] } },
  }));
  const cleanOut = run("node", [bin, "scan", "clean.json"], clean);
  assert.ok(cleanOut.length >= 0); // exit 0 implied (no throw)

  const pkg = JSON.parse(readFileSync(join(clean, "package/package.json"), "utf8"));
  assert.equal(pkg.publishConfig.provenance, true);
  assert.equal(pkg.dependencies, undefined);
});

test("release workflow: OIDC only, pinned, dry-run default", () => {
  const wf = readFileSync(join(root, ".github/workflows/release.yml"), "utf8");
  assert.ok(!/NPM_TOKEN|NODE_AUTH_TOKEN|secrets\./.test(wf));
  assert.match(wf, /id-token: write/);
  assert.equal((wf.match(/id-token: write/g) ?? []).length, 1);
  assert.match(wf, /npm publish --provenance --access public/);
  assert.match(wf, /default: true/);
  for (const m of wf.matchAll(/uses: (\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/);
  // YAML validity via PyYAML (same approach as Phase 31 action tests).
  execFileSync("python3", ["-c",
    "import yaml,sys; d=yaml.safe_load(open(sys.argv[1])); assert 'jobs' in d", join(root, ".github/workflows/release.yml")]);
});
