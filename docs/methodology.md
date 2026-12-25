# Corpus methodology — frozen 24 Dec 2026

This document freezes how the agent-killcam corpus numbers were produced.
It contains aggregates only. Under the anti-diff disclosure lock it contains
no corpus manifest, no repository list, no content or commit hashes, no
per-repository rows, no dangling package names, and no secret values.
Those stay local until the owner clears the coordinated disclosures
(see "Disclosure lock" below). Every rate below carries its exact n/N and
the corpus label: **Sourcegraph+GH-discovered public corpus,
popular-repo biased**. Rates describe this corpus only; they are not an
ecosystem-wide rate.

## Discovery and selection bias

- Discovery: GitHub Code Search (`filename:` queries, 174 rows) plus
  Sourcegraph public search (`file:` regex, forks/archived excluded there,
  4,451 rows). Another code-search index was blocked and not used.
- Verification: every indexed repository was checked via the GitHub API
  for fork status, star count, and privacy. Result: 0 forks, 0
  repositories under 5 stars, 0 repositories owned by this project.
- Fetch: file text at the exact indexed commit, 1 MB size cap.
- Bias, stated plainly: Sourcegraph indexes popular repositories and
  candidates were processed stars-first. Snapshot-weighted median
  repository stars 1,729 (Q1 755,
  Q3 5,601, IQR 4,846 over 4,625 snapshots; repository-weighted
  median 1,549, Q1 719, Q3 4,237, IQR 3,518 over 2,249
  repositories; unit stars, type-7 quartiles);
  3,129/4,625 snapshots come from repositories with 1,000+ stars. This is
  a popular-repository corpus, so headline rates are also stratified by
  star bucket (5-99 / 100-999 / 1000+) and must never be quoted as a
  rate for all public repositories.
- Snapshot mix was capped per file type during harvest, so the file-type
  mix is a design choice, not a natural frequency.

## Corpus composition (frozen)

| file type | snapshots | core? |
|---|---:|---|
| CLAUDE.md | 1,350 | yes |
| mcp.json (incl. .mcp.json) | 1,050 | yes |
| SKILL.md | 1,000 | yes |
| .cursorrules | 375 | yes |
| AGENTS.md | 600 | extra |
| .cursor/rules/*.mdc | 250 | extra |
| **total** | **4,625** | core = 3,775 |

- Deduplication: 4,625 unique (repository, path) pairs; 3,897 unique
  content bodies, so 728 snapshots share identical content with another
  snapshot (templates are the usual reason). Core unique content is
  3,080/3,775.
- Distinct repositories 2,249; distinct owners 2,038.
- Path class: live 4,312/4,625; nonlive 313/4,625. Nonlive means the
  path sits under tests, fixtures, examples, docs, templates, samples,
  demo, or similar segments, or the filename itself is marked
  example/sample/template/fixture/test. Headline rates use live paths
  only; nonlive rows are reported separately, never silently dropped
  from the corpus total.
- Headline denominator: core types + live path class = **3,485**
  snapshots (1,723 repositories, 1,585 owners, 2,875 unique content).
- Data quality: 15 MCP JSON files failed to parse; 1 snapshot contains
  the U+FFFD replacement character and is excluded from byte-exact
  claims. Fetch decoding is exact for UTF-8 files and may differ from
  the true git blob for non-UTF-8 files.

## Counting units

Every tier is counted four ways: snapshots, unique content,
repositories, owners. Snapshot counts are the headline unit and are
snapshot-weighted: identical template content in ten repositories
counts ten times, because ten repositories ship that configuration.
Unique-content counts are always published alongside so a reader who
prefers content weighting can recompute. Repository-level joins (the
Tier 1 test) count repositories, not snapshots.

## Tier definitions

- **Tier 0** — directly dangerous as shipped: a curl/wget pipe-to-shell
  install instruction; a mutable remote-import instruction in a
  rulefile (fetch-and-follow a URL on a moving ref, excluding
  negations, documentation mentions, and version/update checks); a
  dangling claimable npm package referenced by a runner command
  (registry 404 at check time, name withheld under the disclosure
  lock); a plaintext secret-named environment value (key name only is
  ever recorded, never the value).
- **Tier 1** — zero-click lethal trifecta, repository-level join:
  private-read leg + untrusted-ingest leg + outbound-sink leg **and**
  explicit auto-approval evidence. Legs without auto-approval evidence
  are "trifecta-capable, approval unknown" and are never Tier 1 and
  never described as zero-click. Approval state is three-valued
  everywhere: auto-approved (explicit evidence only), approval-required
  (explicit empty allowlist), approval-unknown (absent). Unknown is
  never collapsed into either neighbour.
- **Tier 2** — mutable-default execution and related drift: unpinned
  runner packages (no version, `latest`, or a range; local-bin runners
  executing local files are not package drift), unpinned uvx, floating
  git refs, docker `latest`, broad environment passthrough (at least
  5 secret-named keys, a wildcard, or an explicit env-file argument),
  plaintext-HTTP remote endpoints, wildcard auto-approve on its own
  (an actual live setting or command, not a documentation mention of
  possible values), and broken scoped npm packages (registry 404 but
  the scope exists, so not hijackable — explicitly not Tier 0).
- **Quarantine (unverified)** — snapshots matching a secret-token
  pattern. Counts only; bodies are never excerpted and are not
  tier-analysed, so a quarantined row's tier — including Tier 1 —
  is unverified, not clean. Excluded from every tier numerator and
  star-bucket numerator, but retained in the headline denominator
  (conservative for positive rates; for the Tier 1 zero the
  worst-case bound in `docs/stats-audit.md` applies instead of
  treating quarantine as clean). Quarantine is an appendix,
  not a tier, and quarantined rows are never added to Tier 0 to make
  the headline bigger.
- **Clean** — none of the above fired. Clean means "no rule fired",
  not "safe"; see Limitations.

Endpoint evidence is tagged by host class (`loopback`, `rfc1918`,
`public-non-loopback`) at analysis time, before any host is redacted,
so findings stay adjudicable without publishing hosts.

npm checks: 137 unique packages checked against the registry (cached
HEAD requests). "Claimable" means registry 404 at check time; npm
similarity policy may still block some names. 6 broken scoped packages
were 404 with an existing scope and are Tier 2, not hijackable.
Typosquat-adjacent names (edit distance at most 2 to a canonical
package) were recorded as evidence only and not tiered.

## Frozen headline numbers (core-live, n=3,485)

| tier | snapshots | unique content | repositories | owners |
|---|---:|---:|---:|---:|
| Tier 0 | 11 | 11 | 11 | 11 |
| Tier 1 (zero-click) | 0 | 0 | 0 | 0 |
| Tier 2 | 205 | 179 | 159 | 154 |
| No Tier 0–2 finding ("clean") | 3,262 | 2,678 | 1,587 | 1,461 |
| Quarantine (excluded from rates) | 7 | 7 | 6 | 6 |

- Tier 1 zero-click: **0/3,478 classified snapshots, plus
  7 quarantined snapshots (6 repositories) unverified** — headline
  denominator 3,485, worst case 7/3,485 ≈ 0.20% if every
  quarantined snapshot were Tier 1 (see `docs/stats-audit.md`).
  Trifecta-capable with approval unknown: 10 core-live
  repositories, reported separately. Capability is a
  repository-level cross-cutting flag, not a partition bucket:
  those repositories' snapshots sit in Tier 0, Tier 2, or
  no-finding by their own snapshot rules.
  Quarantined rows were not tier-analysed at all (pre-classification
  quarantine), so Tier 0/Tier 2 carry the same bound: classified-only
  11/3,478 = 0.32% and 205/3,478 = 5.89%; worst case
  18/3,485 = 0.52% and 212/3,485 = 6.08% respectively.
- Tier 0: **11/3,485 = 0.32%**. Stated up front: 8/11 are
  curl-pipe-shell install instructions. The remainder: 1 mutable
  remote import, 1 dangling claimable npm reference (name withheld),
  1 plaintext secret environment value (value never recorded).
  Tier 0 by star bucket: 0/125 (5-99), 7/1,213 (100-999),
  4/2,147 (1000+).
- Tier 2: **205/3,485 = 5.88%**, led by 167 unpinned npx snapshots,
  29 uvx unpinned, 10 wildcard auto-approve, 10 floating git refs,
  5 broken scoped npm, 2 plaintext-HTTP remote (1 repository),
  2 docker latest (1 repository), 1 broad env passthrough. Rule
  counts overlap; they do not sum to 205.
- Full-live corpus (core + extras, live paths): n=4,312; Tier 0
  14/4,312, Tier 1 0/4,312, Tier 2 218/4,312, quarantine 7.
- Official-owner slice (all frames, not a subset of 3,485):
  n=169, Tier 0 0/169, Tier 2 4/169 = 2.37%; core-live official
  subset Tier 2 2/148 = 1.35%.
  This slice is mostly vendor-repository configs, not a quickstart
  benchmark; no official repository is named. A dedicated
  official-quickstart benchmark is a later phase.
- Quarantine total: 9/4,625 snapshots (7 core-live, 2 elsewhere),
  appendix only.

The honest reading, locked with the numbers: zero-click trifecta
0/3,478 classified (7 quarantined unverified, worst case
7/3,485 ≈ 0.20%), Tier 0 rare at 11/3,485, and the broad exposure is
mutable-default execution at 205/3,485 plus 10 wildcard auto-approve
configs and 10 approval-unknown capable chains. The killcam replay
demonstrates what such a chain allows once approved; it is a
demonstration, not a measurement. Every replay carries the watermark
`SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY`.

## Precision audit (stratified, never pooled)

Rules were calibrated in a first audit round that found systematic
false positives (local-bin runners, follow-a-link mentions, flag
parsing, curl negations, manufactured Tier 1 legs, placeholder env
values). Rules were fixed generally — never per-repository — and the
corpus was recounted. A blind adjudication packet then scored
48/53 = 90.6% (Wilson 95% CI 79.7-95.9%, a superpopulation
reference for that sampled packet, not a finite-population
interval), below the 96% bar, so
another general rule-fix round followed (local-bin runners are not
drift; broad-env needs explicit secret-named keys or an env-file;
version/update checks are not remote imports; wildcard needs an
actual live setting). Recount impact: 9 snapshots changed tier
(1 Tier 0 to Clean, 8 Tier 2 to Clean), 10 changed rule set, none
added. A fresh blind packet with expanded excerpts was then
adjudicated without the key.

Report precision per stratum, never as one pooled figure:

- Tier 0 census: population 11, n=11, TP=11, FP=0, weight 5.1%,
  adjudicated **11/11**; finite-population interval exact
  100.0-100.0% (zero width — a census has no sampling variance,
  so no Wilson interval is applied to it).
- Wildcard auto-approve census: population 10, n=10, TP=10, FP=0,
  weight 4.6%, adjudicated **10/10**; exact 100.0-100.0% likewise.
- Other Tier 2: population 195, n=30, TP=29, FP=1, weight 90.3%,
  random sample adjudicated **29/30**; exact finite-population
  (hypergeometric) 95% interval 84.1-99.5%. Wilson 95% CI
  83.3-99.4% is retained for this non-census stratum only, as an
  asymptotic/superpopulation reference. The sole false positive was a
  redaction-insufficiency call on a plaintext-HTTP item whose host
  was verified non-loopback before redaction; the flag was
  substantively correct and no recount followed.
- Stratum-weighted precision estimate:
  (11 + 10 + 195 x 29/30) / 216 = 209.5/216 = 97.0%, with
  195/216 = 90.3% of the population weight on the 29/30 stratum.
  Exact finite-population 95% interval 85.6-99.5%: only the
  sampled stratum carries uncertainty (accepted total FP K=1..31
  by hypergeometric inversion, N=195, n=30, observed FP=1), the
  censuses contribute exactly 21 TP and 0 FP, so precision
  (216-K)/216 needs no multi-stratum convolution. Wilson is
  restricted to the non-census stratum as a superpopulation
  reference, never applied to a census or to the weighted figure.
  The two censuses were revisited after the rule fix and are labelled
  as such; no figure here is a held-out corpus-wide estimate.
  Strata in one line for the release gate: 11/11, 10/10, 29/30.

Audit-frame reconciliation, so the counts cannot drift: an early
15-item Tier 0 audit frame was a full-live draw = 12 core-live census
+ 3 extra-live AGENTS.md curl-pipe-shell rows, with 0 quarantined
rows in the sample. Core-live Tier 0 then moved 12 to 11 when one
mutable-remote-import false positive (a version check) was fixed.
Ledger: 15 (full-live frame) to 12 (core-live, quarantine appendix
only) to 11 (precision fix).

## Disclosure lock

Verification of the quarantined and dangling findings found, in
aggregate: 2 distinct live secrets and 2 dangling npm references
across 4 distinct repositories (1 live-config dangling reference,
1 nonlive). Coordinated-disclosure drafts exist locally; sending is
an owner decision and had not happened at freeze time. Until the
owner clears those disclosures, or the affected rows are redacted
beyond mechanical re-identification:

- No public artifact may contain the corpus manifest, repository
  list, content/commit hashes, per-repository rows, dangling package
  names, or secret values.
- Public numbers are aggregates with exact n/N only.
- The release gate (`research/phase5/gate.sh`) must pass on every
  public-artifact directory: anonymization firewall (secret shapes,
  dangling names incl. obfuscated forms, corpus slugs, banned
  lexicon, bare unquantified claims, hash/manifest leaks, pooled or
  bare precision), anti-diff shingle overlap against the private
  corpus (non-boilerplate overlap must be 0, live-target overlap
  must be 0), and the synthetic-fixture round-trip.

## Reproducing

`docs/reproduce.py` re-runs the analyzer twice against the local
private corpus and the frozen npm cache, checks that both runs and
the frozen summary are byte-identical (comparing digests internally;
digests are never printed, per the lock), verifies the frozen
aggregate table above against `docs/frozen-numbers.json`, and
restores every file the analyzer touches, so reproduction is
non-destructive. Without the private corpus — which cannot be
published under the lock — it verifies the frozen aggregates'
internal consistency only and says so. The analyzer is deterministic
given the corpus and the npm cache; a cache miss would make a polite
registry HEAD request and could change dangling status if the
registry changed since the freeze, which is exactly why the cache is
frozen with the corpus.

## Limitations

- Popular-repo bias is structural (snapshot-weighted median
  1,729 stars, IQR 755-5,601); nothing here
  estimates rates for the long tail of public repositories, private
  repositories, or configurations that never reach a public repo.
- File-type caps make the mix artificial; per-type rates are
  descriptive of the capped sample.
- Static analysis only: approval state, runtime client settings, and
  server behaviour are not observable from a config file. That is why
  approval-unknown is its own state and why the honeypot replay is a
  labelled demonstration.
- Rules are pattern-based; precision is audited as above, but recall
  against novel phrasings is unmeasured. Clean means no rule fired.
- Registry status is a point-in-time check (24 Dec 2026); packages
  can be published, renamed, or removed afterwards.
- Path-class heuristics can misclassify a live config under a
  docs-like path or vice versa; live/nonlive is reported, not hidden.
- One snapshot has replacement-character damage; 15 MCP JSON files
  did not parse and contribute no server legs.
