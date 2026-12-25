# The Rulefile Autopsy

*What 3,485 core-live agent config snapshots actually ship — and what the
official quickstarts teach people to copy. Frozen 24 Dec 2026.
Aggregates only, under the disclosure lock described below.*

![Corpus tiers and official-quickstart benchmark](autopsy-chart.svg)

## The honest headline

We scanned a **Sourcegraph+GH-discovered public corpus,
popular-repo biased** (snapshot-weighted median 1,729 stars;
3,129/4,625 snapshots from repositories with 1,000+ stars). These
are counts in that sample with exact denominators, not a rate for
the whole ecosystem, and the sample design is in
[`methodology.md`](methodology.md).

- **Zero-click lethal trifectas: 0/3,478 classified snapshots,
  plus 7 quarantined snapshots (6 repositories) unverified.**
  Worst case, if every quarantined snapshot were Tier 1:
  7/3,485 ≈ 0.20%. Anyone selling you a scarier number than that
  from this data is rounding in their own favour.
- **Tier 0 (directly dangerous as shipped): 11/3,485 = 0.32%.**
  Stated up front: **8 of the 11 are curl-pipe-shell install
  instructions.** The rest: 1 mutable remote import, 1 dangling
  claimable npm reference (name withheld, see disclosure lock),
  1 plaintext secret environment value (value never recorded).
- **Tier 2 (mutable-default execution): 205/3,485 = 5.88%.**
  This is the broad, boring, real exposure: code that re-resolves
  itself at every launch. 167 unpinned `npx` snapshots, 29
  unpinned `uvx`, 10 wildcard auto-approve, 10 floating git refs,
  and a long tail (rule counts overlap; they do not sum to 205).
- **Trifecta-capable, approval unknown: 10 repositories.** All
  three legs (private read, untrusted ingest, outbound sink) are
  present, but the config carries no explicit auto-approval
  evidence, so they are **not** Tier 1 and are never described
  as zero-click. Approval state is three-valued everywhere in
  this project — auto-approved (explicit evidence only),
  approval-required (explicit empty allowlist), approval-unknown
  (absent) — and unknown is never collapsed into either neighbour.
- **No Tier 0–2 finding ("clean"): 3,262/3,485.** No rule fired,
  not "safe": recall against novel phrasings is unmeasured.
  Quarantined rows were not tier-analysed at all, so Tier 0/Tier 2
  carry the same quarantine bound as Tier 1 (classified-only
  11/3,478 = 0.32%, 205/3,478 = 5.89%; worst case 18/3,485 = 0.52%,
  212/3,485 = 6.08%). The 10 capable repositories are a
  repository-level cross-cutting flag, not a partition bucket.

The killcam replay that accompanies this write-up demonstrates
what a capable chain allows once a human approves the calls. It
is a demonstration, not a measurement, and every replay carries
the watermark `SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY`
with `agent_mode: deterministic_replay`.

## What was scanned

4,625 deduplicated public snapshots (CLAUDE.md 1,350, mcp.json
1,050, SKILL.md 1,000, .cursorrules 375, plus AGENTS.md 600 and
`.cursor/rules/*.mdc` 250 as extras), 2,249 repositories, 0 forks,
0 repositories under 5 stars, 0 of our own. Headline rates use
core types on live paths: **n=3,485** (1,723 repositories).
Classified rows partition exactly: 11 + 0 + 205 + 3,262 = 3,478,
plus 7 quarantine = 3,485. Quarantined rows match a secret-token
pattern; their bodies are never excerpted and are not
tier-analysed, which is why the Tier 1 zero is reported as
0 classified plus 7 unverified instead of a clean 0/3,485.
Full counting rules, attrition, and sensitivity analyses are in
[`methodology.md`](methodology.md) and
[`stats-audit.md`](stats-audit.md).

Precision, stratified and never pooled: Tier 0 census 11/11,
wildcard census 10/10, other Tier 2 sample 29/30; weighted
estimate 97.0% with exact finite-population 95% interval
85.6–99.5%. The interval is wide because 30 adjudications cannot
pin down 195 rows tightly, and we would rather print the wide
interval than a confident point.

## The official-quickstart benchmark

Corpus configs are written by users. Quickstarts are written by
vendors, and users copy them verbatim — so we benchmarked those
separately and explicitly, instead of hiding behind a vendor-repo
slice. Definition: the primary copy-paste server examples from
official protocol/client documentation pages, one entry per
distinct example server, duplicates of the same example on one
page counted once, fetched 24 Dec 2026, each run through the
same parser and analyzer as the corpus scan
([`quickstart_benchmark.mjs`](quickstart_benchmark.mjs),
results in [`quickstart-benchmark.json`](quickstart-benchmark.json)).

**8 examples from 5 official doc pages: clean 5/8, Tier 2 3/8,
Tier 0 0/8, Tier 1 0/8. All three Tier 2 results are the same
rule: unpinned `npx`.**

| official example (fetched 24 Dec 2026) | shape | result |
|---|---|---|
| MCP docs, connect to local servers | local stdio, exact version pin | clean |
| Claude Code MCP quickstart, hosted example | remote https | clean |
| Claude Code MCP quickstart, local example | local stdio, floating `@latest` | Tier 2, unpinned npx |
| VS Code MCP configuration reference, portable local example | local stdio, floating `@latest`, `tools: ["*"]` | Tier 2, unpinned npx |
| VS Code MCP configuration reference, portable HTTP example | remote https, `tools: ["*"]` | clean |
| Cursor guide, local template | local stdio template, unpinned placeholder package | Tier 2, unpinned npx |
| Cursor guide, remote template | remote template, loopback http | clean |
| OpenAI Developers Docs MCP quickstart | remote https | clean |

Reading this table honestly, in both directions:

- Nobody here is shipping a Tier 0 or Tier 1 example. The
  protocol's own quickstart pins an exact version and says why,
  and remote examples use https (the one http template is
  loopback, which the analyzer tags `loopback` and does not
  flag). `tools: ["*"]` is tool *availability*, not approval —
  the VS Code reference says so explicitly — and the analyzer
  does not count it as wildcard auto-approve.
- But 3/8 examples still teach the floating-tag habit that
  produced 167 unpinned-`npx` snapshots in the corpus. A
  quickstart is the most-copied config in any ecosystem; when it
  floats, thousands of repos float with it, and each launch
  silently runs whatever the registry serves that day. Pinning
  is one suffix (`@x.y.z`). The fix is boring, which is exactly
  why it works.
- This is a benchmark of 8 examples, not a vendor ranking. It
  says nothing about any product's runtime approval behaviour,
  which a config snippet cannot show.

For comparison, the frozen corpus official-owner slice (mostly
vendor-repository configs, all frames) was Tier 2 4/169 = 2.37%,
core-live subset 2/148 = 1.35% — a different frame from this
benchmark, reported separately in the stats audit and not mixed
into the 3/8 above.

## What the fix does

`npx agent-killcam@0.1.0 scan` reports the tiers above for your own
config; `--fix` writes a hardened version: floating refs become
exact pins (placeholder pins are labelled unresolved, never
silently clean — you supply the real version), wildcard
auto-approve becomes an explicit empty allowlist, plaintext
secret env values become `${VAR}` references with a rotate note,
http endpoints become https, curl-pipe-shell becomes a
checksum-verified installer, and trifecta-capable chains get
approval gating plus an exact-origin egress allowlist. Pinning
alone does not break a capability exfil path, and the tool says
so wherever it offers a pin.

## Disclosure lock

Verification of the quarantined and dangling findings found, in
aggregate, 2 distinct live secrets and 2 dangling npm references
across 4 distinct repositories. Coordinated-disclosure drafts
exist locally; sending is an owner decision. Until the owner
clears those disclosures, no public artifact contains the corpus
manifest, repository list, hashes, per-repository rows, dangling
package names, or secret values — including this one. Public
numbers are aggregates with exact n/N only, and the release gate
(anonymization firewall + anti-diff shingle overlap + fixture
round-trip) must pass on every public-artifact directory.

## Limitations

Popular-repo bias is structural; nothing here estimates rates
for the long tail, private repositories, or configs that never
reach a public repo. File-type caps make the mix artificial.
Static analysis cannot see runtime approval settings, which is
why approval-unknown is its own state. Registry status is a
point-in-time check (24 Dec 2026). The quickstart benchmark is
8 examples from 5 pages on one date; docs change, and the
benchmark script is the record of exactly what was measured.

Reproduce the frozen aggregates with `python3 docs/reproduce.py`
and the benchmark with `node docs/quickstart_benchmark.mjs`.
