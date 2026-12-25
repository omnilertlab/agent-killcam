// Phase 35: flagship README bound to the same claim lint + frozen
// numbers as the Phase 39 FAQ, with negative assertions (Neon carry:
// injected FUD, unqualified wording, drifted numbers must fail).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, statSync, existsSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { lintClaims } from "./claim-lint.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const readme = readFileSync(join(root, "README.md"), "utf8");
const faq = readFileSync(join(root, "docs/faq.md"), "utf8");
const frozen = JSON.parse(readFileSync(join(root, "docs/frozen-numbers.json"), "utf8"));

test("readme + faq pass the shared claim lint", () => {
  assert.deepEqual(lintClaims(readme, frozen), []);
  assert.deepEqual(lintClaims(faq, frozen), []);
});

test("claim lint negative assertions", () => {
  const cases = [
    [readme + "\nA lethal trifecta in the wild epidemic.\n", /banned lexicon/],
    [readme + "\nTier 1: 0/3,485. Nothing to see.\n", /unqualified 0\/3,485/],
    [readme.replace("11/3,485 = 0.32%", "19/3,485 = 0.55%"), /missing frozen claim/],
    [readme.replace("7 quarantined", "0 quarantined"), /missing frozen claim/],
    [readme.replace("Pin ≠ exfil fix", "Pinning fixes everything"), /missing invariant/],
    [readme + "\nThis is a systemic problem.\n", /bare systemic/],
    [readme.replace("popular-repo biased", "representative"), /missing invariant/],
  ];
  for (const [text, re] of cases) {
    const v = lintClaims(text, frozen);
    assert.ok(v.some((x) => re.test(x)), `expected ${re} in ${JSON.stringify(v)}`);
  }
});

test("readme assets: loop <8MB, logged-out mp4, demo traces, badges", () => {
  for (const f of ["docs/assets/killcam-loop.webp", "docs/assets/killcam-loop.gif"]) {
    assert.ok(existsSync(join(root, f)), f);
    assert.ok(statSync(join(root, f)).size < 8 * 1024 * 1024, `${f} >= 8MB`);
    assert.ok(readme.includes(f), `readme does not reference ${f}`);
  }
  assert.ok(existsSync(join(root, "docs/assets/killcam.mp4")));
  assert.ok(readme.includes("docs/assets/killcam.mp4"), "logged-out mp4 link");
  for (const slug of ["11-trifecta-capable", "05-wildcard-auto-approve", "01-curl-pipe-shell"])
    assert.ok(readme.includes(`omnilertlab.github.io/agent-killcam/?a=${slug}`), slug);
  for (const link of ["docs/action-recipes.md", "docs/autopsy.md", "docs/faq.md",
                      "docs/shield.md", "LICENSE"])
    assert.ok(readme.includes(link), `readme missing ${link}`);
  // Phase 1 guard: no outbound link to the engine repo.
  assert.ok(!/mcp-doctor/.test(readme), "readme links engine repo");
  // Neon 35 carry: hero renders as Markdown <img>; GitHub strips
  // <source type="image/webp"> and relative <video>, so neither may appear.
  assert.match(readme, /!\[[^\]]*\]\(docs\/assets\/killcam-loop\.webp\)/);
  assert.ok(!/<source[^>]*image\/webp/.test(readme), "webp <source> stripped by GitHub");
  assert.ok(!/<video/.test(readme), "relative <video> stripped by GitHub; mp4 must be a link");
  // No fake npm version badge before publish.
  assert.ok(!/img\.shields\.io\/npm/.test(readme), "premature npm badge");
});

test("phase44 hostile: no unpinned self-npx, no tracked launch drafts, units honest", () => {
  assert.ok(!/npx agent-killcam(?!@)/.test(readme), "unpinned self npx");
  assert.ok(!/actions\/checkout@v/.test(readme), "unpinned checkout example");
  assert.match(readme, /snapshots,\nnot 3,485 distinct repositories/);
  assert.match(readme, /rule counts overlap and do not sum to 205/);
  const gi = readFileSync(join(root, ".gitignore"), "utf8");
  assert.match(gi, /^launch\/$/m);
  // Neon Phase 44: quarantine bound symmetric across tiers; capable
  // is a cross-cutting repo flag; clean = no Tier 0-2 finding.
  for (const s of ["11/3,478 = 0.32%", "205/3,478 = 5.89%",
                   "18/3,485 = 0.52%", "212/3,485 = 6.08%",
                   "not tier-analysed", "cross-cutting flag",
                   "No Tier 0–2 finding"])
    assert.ok(readme.includes(s), `readme missing quarantine accounting: ${s}`);
  const stats = readFileSync(join(root, "docs/stats-audit.md"), "utf8");
  for (const s of ["18/3,485 = 0.52%", "212/3,485 = 6.08%",
                   "not a partition bucket", "no Tier 0–2 finding"])
    assert.ok(stats.includes(s), `stats-audit missing: ${s}`);
});
