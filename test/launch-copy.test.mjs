// Phase 40: native launch copy bound to frozen numbers + claim lint.
// Drafts only until Phase 45 T+0; no channel copy may outrun the data.
import { test as nodeTest } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { lintClaims } from "./claim-lint.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const copyPath = join(root, "launch/launch-copy.md");
const copy = existsSync(copyPath) ? readFileSync(copyPath, "utf8") : "";
// launch/ is gitignored (drafts never ship in the public repo); skip in public CI.
const test = (name, fn) => nodeTest(name, { skip: !copy }, fn);
const frozen = JSON.parse(readFileSync(join(root, "docs/frozen-numbers.json"), "utf8"));

const SECTIONS = ["Hacker News", "Reddit — r/netsec", "Reddit — r/ClaudeAI", "X — thread", "LinkedIn", "Product Hunt"];
function section(name) {
  const start = copy.indexOf(`## ${name}`);
  assert.ok(start >= 0, `missing section ${name}`);
  const end = copy.indexOf("\n## ", start + 3);
  return copy.slice(start, end < 0 ? undefined : end);
}

test("launch copy passes shared claim lint", () => {
  assert.deepEqual(lintClaims(copy, frozen), []);
});

test("every channel carries exact qualified stats + honest positioning", () => {
  for (const name of SECTIONS) {
    const s = section(name);
    for (const claim of ["0/3,478", "7 quarantined", "205/3,485"])
      assert.ok(s.includes(claim), `${name} missing ${claim}`);
    assert.match(s, /popular-repo biased|biased sample|biased corpus/, `${name} sample label`);
    assert.match(s, /[Ss]ynthetic/, `${name} synthetic disclosure`);
    assert.ok(!/\b(only|unique|best|first-ever|world's first)\b/i.test(s),
      `${name} uniqueness claim`);
    assert.ok(!/mcp-doctor/.test(s), `${name} engine-repo leak`);
  }
});

test("Neon r2: Reddit headline + quarantine caveat stay qualified", () => {
  const claude = section("Reddit — r/ClaudeAI");
  assert.match(claude, /^Title: .*Confirmed zero-click trifecta: 0 \(7 unverified\)\./m);
  assert.ok(claude.includes("worst case 7/3,485 ≈ 0.20%"));
  assert.ok(!/Zero-click trifecta: 0\./.test(claude), "unqualified zero headline");
  const netsec = section("Reddit — r/netsec");
  assert.match(netsec, /excluded from confirmed\s+Tier 1 rate \(0\/3,478; included in worst-case bound 7\/3,485 and\s+core-live n=3,485 denominator\)/);
  assert.ok(!netsec.includes("excluded from rates"), "contradictory caveat");
});

test("platform constraints: HN title, X posts, PH tagline, leak lock", () => {
  const hnTitle = copy.match(/^Show HN:.*$/m)[0];
  assert.ok(hnTitle.length <= 80, `HN title ${hnTitle.length}`);
  const posts = copy.match(/^[1-5]\/ .*$/gm);
  assert.equal(posts.length, 5);
  for (const p of posts) assert.ok(p.length <= 280, `X post ${p.length}: ${p}`);
  const tagline = copy.match(/^Tagline \(<= 60 chars\): (.*)$/m)[1];
  assert.ok(tagline.length <= 60, `PH tagline ${tagline.length}`);
  assert.match(copy, /DRAFTS ONLY/);
  assert.match(copy, /Phase 45 T\+0/);
  for (const url of ["https://github.com/omnilertlab/agent-killcam",
                     "https://omnilertlab.github.io/agent-killcam/"])
    assert.ok(copy.includes(url), url);
});

test("Neon 40 polish: PH description, maker disclosure, gallery alt", () => {
  const ph = section("Product Hunt");
  const desc = ph.match(/Description \(<= 260 chars\):\n([^\n]+)/)[1];
  assert.ok(desc.length <= 260, `PH description ${desc.length}`);
  for (const c of ["0/3,478", "7 quarantined", "205/3,485", "popular-repo biased", "Synthetic"])
    assert.ok(desc.includes(c), `PH desc missing ${c}`);
  assert.match(section("Reddit — r/ClaudeAI"), /I built agent-killcam/);
  assert.match(section("Reddit — r/netsec"), /I built agent-killcam/);
  assert.match(section("X — thread"), /^1\/ I built agent-killcam/m);
  const alts = ph.match(/Alt:/g) || [];
  assert.equal(alts.length, 5, "gallery alt text for all 5 assets");
});
