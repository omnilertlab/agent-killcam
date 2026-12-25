// Shared claim lint (Phase 39 FAQ + Phase 35 README): public copy may
// not outrun docs/frozen-numbers.json or the honesty invariants.
// Returns violation strings; empty array = clean.
const fmt = (n) => n.toLocaleString("en-US");

export function requiredClaims(frozen) {
  const c = frozen.core_live;
  const classified = frozen.phase27_audit.classified_denominator;
  return [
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
    "11/11", "10/10", "29/30",
    "97.0%", "85.6–99.5%",
    "5/8", "3/8", "0/8",
    "median " + fmt(frozen.corpus.median_repo_stars),
  ];
}

const BANNED = [
  /trifecta in the wild/i, /\bcrisis\b/i, /\bepidemic\b/i,
  /\bprevalence\b/i, /\bPWNED\b/,
  /zero-click (?:lethal )?trifecta (?:found|observed|in)/i,
];

const INVARIANTS = [
  [/Pin ≠ exfil fix/, "pin != exfil fix"],
  [/never collapsed/, "approval-unknown never collapsed"],
  [/never described as\s+zero-click/, "unknown never zero-click"],
  [/SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/, "watermark"],
  [/deterministic_replay/, "deterministic_replay"],
  [/popular-repo biased/, "popular-repo biased label"],
  [/Not an ecosystem rate/, "not an ecosystem rate"],
  [/placeholder fix\s+is never silently clean/, "placeholder honesty"],
  [/no measured superiority claim/i, "no superiority claim"],
];

export function lintClaims(text, frozen) {
  const violations = [];
  for (const s of requiredClaims(frozen))
    if (!text.includes(s)) violations.push(`missing frozen claim: ${s}`);
  for (const re of BANNED)
    if (re.test(text)) violations.push(`banned lexicon: ${re}`);
  if (/(?<![\d,])0\/3,485/.test(text))
    violations.push("unqualified 0/3,485");
  for (const [re, name] of INVARIANTS)
    if (!re.test(text)) violations.push(`missing invariant: ${name}`);
  for (const line of text.split("\n"))
    if (/\bsystemic\b/i.test(line) && !/\d+\s*\/\s*[\d,]+/.test(line))
      violations.push(`bare systemic: ${line.trim()}`);
  return violations;
}
