// Phase 39: hostile FAQ claim lint — every number tied to frozen
// numbers, banned lexicon absent, honesty invariants present.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const faq = readFileSync(join(root, "docs/faq.md"), "utf8");
const frozen = JSON.parse(readFileSync(join(root, "docs/frozen-numbers.json"), "utf8"));
const fmt = (n) => n.toLocaleString("en-US");

test("faq numbers match frozen-numbers.json", () => {
  const c = frozen.core_live;
  const classified = frozen.phase27_audit.classified_denominator;
  for (const s of [
    `${c.tier1_zero_click}/${fmt(classified)} classified`,
    `${c.quarantine_excluded_from_rates} quarantined`,
    `7/${fmt(c.snapshots)} ≈ 0.20%`,
    `${c.tier0}/${fmt(c.snapshots)} = 0.32%`,
    `${c.tier2}/${fmt(c.snapshots)} = 5.88%`,
    `${fmt(c.clean)}/${fmt(c.snapshots)}`,
    `${c.rules_snapshots.curl_pipe_shell}/${c.tier0}`,
    `${c.rules_snapshots.wildcard_auto_approve}/${fmt(c.snapshots)}`,
    `${frozen.npm.dangling_claimable}/${frozen.npm.unique_packages_checked}`,
    `${frozen.npm.broken_scoped} broken scoped`,
    `${frozen.official_owner.tier2}/${frozen.official_owner.snapshots}`,
    "2/148 = 1.35%",
    "11/11", "10/10", "29/30",
    "97.0%", "85.6–99.5%",
    "5/8", "3/8", "0/8",
    `${fmt(frozen.corpus.snapshots)}`,
    "median " + fmt(frozen.corpus.median_repo_stars),
  ]) assert.ok(faq.includes(s), `faq missing frozen claim: ${s}`);
});

test("faq honesty invariants, no FUD lexicon", () => {
  for (const re of [/trifecta in the wild/i, /\bcrisis\b/i, /\bepidemic\b/i,
                    /\bprevalence\b/i, /\bPWNED\b/,
                    /zero-click (?:lethal )?trifecta (?:found|observed|in)/i])
    assert.ok(!re.test(faq), `banned lexicon in faq: ${re}`);
  // Tier 1 zero is never unqualified over the headline denominator.
  assert.ok(!/(?<![\d,])0\/3,485/.test(faq), "unqualified 0/3,485 in faq");
  assert.match(faq, /Pin ≠ exfil fix/);
  assert.match(faq, /never collapsed/);
  assert.match(faq, /never described as\s+zero-click/);
  assert.match(faq, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
  assert.match(faq, /deterministic_replay/);
  assert.match(faq, /Recall[\s\S]{0,40}[Uu]nmeasured/);
  assert.match(faq, /popular-repo biased/);
  assert.match(faq, /Not an ecosystem rate/);
  assert.match(faq, /placeholder fix\s+is never silently clean/);
  assert.match(faq, /no measured superiority claim/);
  // every systemic use carries an n/N on the same line (firewall rule)
  for (const line of faq.split("\n"))
    if (/\bsystemic\b/i.test(line))
      assert.match(line, /\d+\s*\/\s*[\d,]+/, `bare systemic: ${line}`);
});

test("hostile-review matrix covers every question", () => {
  const questions = [...faq.matchAll(/^## "/gm)].length;
  const rows = [...faq.matchAll(/^\| [^|]+ \| [^|]+ \| §\d+[^|]*\|$/gm)].length;
  assert.ok(questions >= 15, `only ${questions} hostile questions`);
  assert.equal(rows, questions, "matrix row per question");
});
