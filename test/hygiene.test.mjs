// Phase 34: repo hygiene — community files, templates, Discussions
// config, .gitignore, Neon Phase-33 carries, local secrets-pattern scan
// over public files (counts only; values are never printed).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");

test("community files present and honest", () => {
  for (const f of ["REPRODUCE.md", "SECURITY.md", "CONTRIBUTING.md", "LICENSE",
                   ".github/CODEOWNERS", ".github/PULL_REQUEST_TEMPLATE.md",
                   ".github/ISSUE_TEMPLATE/config.yml",
                   ".github/ISSUE_TEMPLATE/bug.yml",
                   ".github/ISSUE_TEMPLATE/false-positive.yml",
                   ".github/DISCUSSION_TEMPLATE/general.yml",
                   ".github/workflows/ci.yml", ".github/workflows/release.yml"])
    assert.ok(existsSync(join(root, f)), `missing ${f}`);
  assert.match(read("SECURITY.md"), /security\/advisories\/new/);
  assert.match(read("SECURITY.md"), /[Nn]ever paste a real/);
  const repro = read("REPRODUCE.md");
  assert.match(repro, /0\/3,478 classified \+ 7 quarantined/);
  assert.match(repro, /popular-repo biased/);
  assert.match(repro, /docs\/reproduce\.py/);
  assert.ok(!/openssf|scorecard badge/i.test(repro + read("CONTRIBUTING.md")),
    "no OpenSSF claim (Carbon cut it from Phase 34)");
  assert.match(read(".github/CODEOWNERS"), /@omnilertlab/);
  assert.match(read(".github/ISSUE_TEMPLATE/config.yml"), /discussions/);
  const gi = read(".gitignore");
  for (const pat of ["node_modules/", ".env", "research/corpus/",
                     "research/phase5/private/", "release/", "gates/", "STATE.md"])
    assert.ok(gi.includes(pat), `.gitignore missing ${pat}`);
  // dist must stay tracked: the composite Action runs it from a checkout.
  assert.ok(!/^dist\/?$/m.test(gi) && !gi.includes("packages/*/dist"));
});

test("templates and workflows are valid YAML, actions SHA-pinned", () => {
  const yamls = [".github/ISSUE_TEMPLATE/config.yml", ".github/ISSUE_TEMPLATE/bug.yml",
    ".github/ISSUE_TEMPLATE/false-positive.yml", ".github/DISCUSSION_TEMPLATE/general.yml",
    ".github/workflows/ci.yml", ".github/workflows/release.yml", "action.yml"];
  execFileSync("python3", ["-c",
    "import yaml,sys; [yaml.safe_load(open(p)) for p in sys.argv[1:]]",
    ...yamls.map((p) => join(root, p))]);
  for (const wf of [".github/workflows/ci.yml", ".github/workflows/release.yml"])
    for (const m of read(wf).matchAll(/uses: (\S+)/g))
      assert.match(m[1], /@[0-9a-f]{40}$/, `${wf} unpinned ${m[1]}`);
});

test("Neon Phase-33 carries: npm floor, environment, tag parity", () => {
  const wf = read(".github/workflows/release.yml");
  assert.match(wf, /node-version: "24"/);
  assert.match(wf, /npm >= 11\.5\.1 required/);
  assert.match(wf, /environment: npm-publish/);
  assert.match(wf, /tag-parity\.mjs/);
  assert.match(wf, /publish_version/);
  const stage = read("scripts/stage-release.mjs");
  assert.match(stage, /git\+https:\/\/github\.com\/omnilertlab\/agent-killcam\.git/);
  // tag-parity behaviour against the staged package
  execFileSync("node", [join(root, "scripts/stage-release.mjs")], { cwd: root });
  const pkg = JSON.parse(read("release/agent-killcam/package.json"));
  const parity = (env) => {
    try {
      execFileSync("node", [join(root, "scripts/tag-parity.mjs")],
        { cwd: root, env: { ...process.env, ...env }, stdio: "pipe" });
      return 0;
    } catch (e) { return e.status; }
  };
  assert.equal(parity({ REF_NAME: `v${pkg.version}` }), 0);
  assert.equal(parity({ REF_NAME: "v9.9.9" }), 3);
  assert.equal(parity({ EXPECTED_VERSION: pkg.version }), 0);
  assert.equal(parity({ EXPECTED_VERSION: "9.9.9" }), 3);
  assert.equal(parity({}), 3);
});

test("secrets-pattern scan over public files: zero hits", () => {
  const skip = new Set(["node_modules", "research", "gates", "launch",
    "prototype", "release", ".git"]);
  const patterns = [
    /AKIA[0-9A-Z]{16}/, /ghp_[A-Za-z0-9]{36}/, /github_pat_[A-Za-z0-9_]{20,}/,
    /sk-[A-Za-z0-9]{32,}/, /xox[baprs]-[A-Za-z0-9-]{10,}/,
    /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    /npm_[A-Za-z0-9]{36}/,
  ];
  let scanned = 0, hits = 0;
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      if (skip.has(name)) continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) { walk(p); continue; }
      if (!/\.(md|yml|yaml|json|mjs|js|ts|py|sh|html|css|txt)$/.test(name)) continue;
      if (p.includes("/test/") || p.endsWith(".test.mjs")) continue; // planted fixtures
      scanned++;
      const text = readFileSync(p, "utf8");
      for (const re of patterns) if (re.test(text)) hits++;
    }
  };
  walk(root);
  assert.ok(scanned > 50, `scanned only ${scanned}`);
  assert.equal(hits, 0, "secret-shaped value in a public file (value withheld)");
});
