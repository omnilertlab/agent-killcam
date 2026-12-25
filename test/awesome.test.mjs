// Phase 41: awesome-list PR staging pack — eligibility + leak lock.
// Staged only; nothing may be forked or submitted before Phase 45 T+0.
import { test as nodeTest } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { lintClaims } from "./claim-lint.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packPath = join(root, "launch/awesome-pr-pack.md");
const pack = existsSync(packPath) ? readFileSync(packPath, "utf8") : "";
// launch/ is gitignored (drafts never ship in the public repo); skip in public CI.
const test = (name, fn) => nodeTest(name, { skip: !pack }, fn);
const frozen = JSON.parse(readFileSync(join(root, "docs/frozen-numbers.json"), "utf8"));

test("awesome pack passes shared claim lint", () => {
  assert.deepEqual(lintClaims(pack, frozen), []);
});

test("leak lock + org-only forks + maker disclosure", () => {
  assert.match(pack, /STAGED ONLY/);
  assert.match(pack, /Phase 45 T\+0/);
  assert.match(pack, /omnilertlab-products org only/);
  assert.match(pack, /[Mm]aker (here|status disclosed)/);
  assert.ok(!/mcp-doctor/.test(pack), "engine-repo leak");
  const entryLines = pack.split("\n").filter(l => l.startsWith("- [agent-killcam]")).join("\n");
  assert.ok(!/\b(only|unique|best|first-ever|world's first)\b/i.test(entryLines),
    "uniqueness claim in staged entry");
});

test("eligibility audit: eligible, blocked and ineligible lists named", () => {
  for (const repo of ["punkpeye/awesome-mcp-devtools", "ottosulin/awesome-ai-security",
                      "jamesmurdza/awesome-ai-devtools", "Puliczek/awesome-mcp-security"])
    assert.match(pack, new RegExp(repo.replace("/", "\\/") + ".*ELIGIBLE"), repo);
  assert.match(pack, /hesreallyhim\/awesome-claude-code.*BLOCKED/);
  assert.match(pack, /14\+ days old/);
  assert.match(pack, /punkpeye\/awesome-mcp-servers.*INELIGIBLE/);
  assert.match(pack, /agarrharr\/awesome-cli-apps.*INELIGIBLE/);
  assert.match(pack, /archived/);
});

test("every staged entry links only the canonical repo with exact stats", () => {
  const entries = pack.match(/^- \[agent-killcam\]\(https:\/\/github\.com\/omnilertlab\/agent-killcam\)/gm);
  assert.equal(entries.length, 5);
  for (const claim of ["0/3,478", "7 quarantined", "205/3,485", "popular-repo biased"])
    assert.ok(pack.includes(claim), claim);
  assert.ok(!/https:\/\/github\.com\/(?!omnilertlab\/agent-killcam)/.test(
    pack.replace(/punkpeye\/|ottosulin\/|jamesmurdza\/|Puliczek\/|hesreallyhim\/|agarrharr\//g, "")),
    "non-canonical github link");
});
