# Anti-hype statistical audit — Phase 27, 24 Dec 2026

Aggregates only, under the same anti-diff disclosure lock as
`docs/methodology.md`: no manifest, repository rows, hashes, dangling
names, or secret values. Corpus label on every rate:
**Sourcegraph+GH-discovered public corpus, popular-repo biased**.
Nothing here estimates a rate beyond this corpus.
Recompute with `python3 docs/stats_audit.py`.

## 1. Denominator reconciliation (the 7-row gap)

Core-live snapshots partition exactly, with no unclassified or
double-counted row:

11 Tier 0 + 0 Tier 1 + 205 Tier 2 + 3,262 no-Tier-0–2-finding
("clean") = 3,478 classified;
3,478 + 7 quarantine = **3,485** core-live snapshots.

Quarantine accounting is symmetric across tiers (Neon Phase 44):
quarantined rows were quarantined pre-classification (secret-token
pattern match) and were **not tier-analysed at all** — they passed
no Tier 0/Tier 2 screening either. So every tier carries the same
attrition bound as Tier 1: classified-only rates are Tier 0
11/3,478 = 0.32% and Tier 2 205/3,478 = 5.89%; worst case, if all
7 quarantined snapshots belonged to one tier, Tier 0 would be
18/3,485 = 0.52% and Tier 2 would be 212/3,485 = 6.08% (each bound
is a separate extreme; the 7 rows cannot be in every tier at once).
The 10 trifecta-capable approval-unknown repositories are likewise
not a partition bucket: capability is a repository-level flag
(legs unioned across a repository's snapshots), cross-cutting the
snapshot partition — those repositories' snapshots are counted in
Tier 0, Tier 2, or no-finding by their own snapshot rules. That is
why the 3,262 row is labelled "no Tier 0–2 finding", not "safe"
and not "not capable".

The gap is quarantine, all of it. Quarantined rows are excluded from
every tier numerator and from bucket numerators, but they **stay in
the headline denominator**: rates are locked to n=3,485, which is
the conservative choice for positive rates (it can only lower a
rate). It is **not** conservative for a zero claim: treating the
7 quarantined rows as Tier-1-clean would be anti-conservative,
because quarantined bodies are not tier-analysed at all. Section 3
therefore reports Tier 1 as 0 classified plus 7 unverified, with
an attrition-adjusted worst-case bound. On the
classified-only denominator the same counts read Tier 0
11/3,478 = 0.32% and Tier 2 205/3,478 = 5.89%, versus headline
11/3,485 = 0.32% and 205/3,485 = 5.88%. The choice is immaterial
at the quoted precision and is now explicit instead of implied.

Attrition from harvest to headline denominator, nothing hidden:
4,625 snapshots − 850 extra file types (AGENTS.md 600 + .mdc 250)
= 3,775 core; 3,775 − 290 core nonlive-path rows = 3,485 core-live.
The other cells, for completeness: extra-live 827, extra-nonlive
23, live total 4,312, nonlive total 313.

## 2. Stratified precision, with a valid interval

Strata in one line: 11/11, 10/10, 29/30.
Flagged population 216 = Tier 0 11 + Tier 2 205. Per stratum
(n = adjudicated, weight = population share of 216):

| stratum | population | n | TP | FP | weight | exact 95% (finite population) |
|---|---:|---:|---:|---:|---:|---|
| Tier 0 census | 11 | 11 | 11 | 0 | 5.1% | 100.0–100.0% (exact, zero width) |
| Wildcard census | 10 | 10 | 10 | 0 | 4.6% | 100.0–100.0% (exact, zero width) |
| Other Tier 2 sample | 195 | 30 | 29 | 1 | 90.3% | 84.1–99.5% (hypergeometric) |

Two different statements must not be conflated:

- **Finite population (this corpus):** the two censuses are exact —
  every flagged row in those strata was adjudicated, so each census
  contributes exactly its population in TP and 0 FP, with a
  zero-width interval (100.0–100.0%); no Wilson interval is applied
  to a census, because that would fabricate variance where the
  finite-population count is known. Only the one sampled stratum
  carries uncertainty, so no multi-stratum convolution is needed:
  total FP K equals the sampled stratum's FP exactly. Inverting
  the hypergeometric test (N=195, n=30, observed FP=1; two
  one-sided 2.5% tails) accepts K between 1 and 31 at 95%, i.e.
  sampled-stratum precision (195−K)/195 = 84.1–99.5%. Combining
  strata: precision = (216−K)/216, giving the endpoints
  (216−31)/216 = 85.6% and (216−1)/216 = 99.5%. The point estimate
  uses estimated FP 195×1/30 = 6.5, i.e. TP 209.5/216. So corpus
  precision is **97.0% point estimate, exact 95% interval
  85.6–99.5%**. The interval is wide because 30 adjudications
  cannot pin down 195 rows tightly; quoting 97.0% without it
  would overstate certainty. A normal-approximation interval was
  rejected: it crosses 100% and misbehaves this close to the
  boundary.
- **Superpopulation (hypothetical similar corpora):** Wilson is
  retained only for the one non-census stratum, as an
  asymptotic/superpopulation reference: other Tier 2 sample
  29/30, Wilson 95% 83.3–99.4%. It is not a finite-population
  interval (no finite-population correction), it is never applied
  to either census, and never to the weighted 97.0% figure itself;
  a weighted stratified proportion does not have binomial
  variance, and the plug-in variance would also pretend the
  perfect censuses prove a zero error rate elsewhere.

The sole sampled FP was a redaction-insufficiency call; the flag was
substantively correct (host verified non-loopback pre-redaction),
so counting it as FP is conservative. Audit ledger 15 → 12 → 11 is
reconciled in `docs/methodology.md` (full-live frame, core-live
subset, one general rule fix); no quarantined row was in any audit
frame. Precision is conditional on adjudication; recall is
unmeasured, so no F-score or completeness claim is made anywhere.

## 3. Zero bucket and slice denominators

**Tier 1 = 0 is a routing result, not a dead rule.** Positive
control on the synthetic capable fixture (private-read +
untrusted-ingest + outbound-sink legs): approval absent routes to
capable/approval-unknown, never Tier 1; adding explicit wildcard
auto-approval to the same legs routes to Tier 1
(`lethal_trifecta_zero_click`); explicit empty allowlists route
back to not-Tier-1. The corpus contains 10 core-live
trifecta-capable approval-unknown repositories and 0 with the
explicit auto-approval evidence Tier 1 requires among classified
rows. The exact in-corpus statement is therefore **0/3,478
classified snapshots (0.00%), plus 7 quarantined snapshots in
6 repositories whose Tier 1 status is unverified** — quarantined
because they match a secret-token pattern, and the analyzer does
not tier-analyse quarantined bodies, so they were not individually
verified Tier-1-negative. The headline 0/3,485 must be read that
way, never as proof that all 3,485 are Tier-1-clean. Attrition-
adjusted worst case, if every quarantined snapshot were Tier 1:
**7/3,485 ≈ 0.20%** snapshot-weighted in-corpus (at most
6 repositories at repository level). Separately, as a
superpopulation/binomial reference only — assuming i.i.d. sampling
from a larger population, which this stars-first corpus is not —
the Wilson 95% upper bound for 0/3,478 is 0.11%, and for the
worst-case 7/3,485 it is 0.41% (interval 0.10–0.41%). The 0.11%
figure is not an in-corpus bound and must not be quoted as one.
None of this is evidence that zero-click chains cannot exist
elsewhere, because approval state mostly lives in runtime client
settings a config file does not show.

**Official-owner slice:** the frozen 4/169 is an all-frame slice —
169 official-owner snapshots across core/extra and live/nonlive
(165 Clean, 4 Tier 2, 0 Tier 0, 0 quarantine; 43 repositories,
10 owners). It is not a subset of the 3,485 headline denominator.
Frame relation, exactly: 169 = 148 core-live + 6 core-nonlive +
14 extra-live + 1 extra-nonlive. The 4 Tier 2 split 2 core-live +
2 core-nonlive + 0 extra. The core-live official subset is
148 snapshots with Tier 2 2/148 = 1.35%; the all-frame figure is
4/169 = 2.37%. Both are
vendor-repository configs, not a quickstart benchmark, and neither
supports a vendor-versus-community comparison.

**npm slice:** denominator 137 unique packages referenced by runner
commands and checked against the registry — packages, not
snapshots. Dangling claimable: 2/137 packages (1 referenced from a
core-live config, 1 from a nonlive config; names withheld).
Broken scoped: 6/137 packages, referenced by 5 core-live
snapshots. The two categories are disjoint by construction
(claimable = scope absent or unscoped 404; broken scoped = scope
exists), so 8/137 packages returned registry 404 in total,
split 2 claimable + 6 scope-exists. Package rates and snapshot
rates must not be mixed. The npm slice and the official-owner
slice are independent frames with different units (unique
packages referenced by runner commands across the corpus versus
official-owner snapshots); they have no denominator relation, are
not cross-tabulated, and must not be combined.

**Median stars:** unit is GitHub stars of the snapshot's
repository, quartiles by linear interpolation (type-7). The
snapshot-weighted distribution over 4,625 snapshots (each snapshot
carries its repository's star count) has Q1 755, median 1,729,
Q3 5,601, IQR 4,846 stars. The repository-weighted distribution
over 2,249 distinct repositories has Q1 719, median 1,549,
Q3 4,237, IQR 3,518 stars. Either way the corpus is popular-repo
biased; the snapshot figure is the one matching snapshot-weighted
rates.

**Tier 0 framing:** 11/3,485 = 0.32%, and 8/11 are curl-pipe-shell
install instructions. The remaining 3 are one each of mutable
remote import, dangling npm reference, plaintext secret env. Any
copy leading with Tier 0 must state the 8/11 composition in the
same breath; the headline exposure remains Tier 2 mutable-default
execution, 205/3,485 = 5.88%.

**Gate counts:** anti-diff "37" is a file count, not a check
count and not a diff count: the Phase 27 gate scanned 37 public
files and found 0 non-boilerplate shingle overlap with the corpus
and 0 live-target overlap (PASS). Fixture round-trip is 14/14
fixtures passing (0 failures), not a sample.

## 4. Sensitivity: same counts, other weightings

| weighting | Tier 0 | Tier 2 |
|---|---|---|
| Snapshot (headline) | 11/3,485 = 0.32% | 205/3,485 = 5.88% |
| Classified-only denominator | 11/3,478 = 0.32% | 205/3,478 = 5.89% |
| Unique content | 11/2,875 = 0.38% | 179/2,875 = 6.23% |
| Repository (any snapshot) | 11/1,723 = 0.64% | 159/1,723 = 9.23% |
| Full-live frame | 14/4,312 = 0.32% | 218/4,312 = 5.06% |

Repository-weighted counts overlap (a repository can hold both a
Tier 2 and a Clean snapshot), so they are "repositories with at
least one", never a partition. Unique-content counts do partition
(11 + 179 + 2,678 + 7 = 2,875).

Star-bucket sensitivity (core-live, snapshot-weighted): Tier 2 is
13/125 = 10.40% in 5–99 stars, 87/1,213 = 7.17% in 100–999, and
105/2,147 = 4.89% in 1000+. Tier 0 is 0/125, 7/1,213 = 0.58%,
4/2,147 = 0.19%. The gradient is descriptive of this
stars-first-discovered corpus — small buckets, capped file mix,
and discovery bias forbid reading it as "popular repositories are
safer" in general. It does show the headline 5.88% is not an
artefact of one bucket: every bucket carries mutable-default
execution, and the least-starred bucket carries the most.

## Verdict

No frozen headline number changes. What changes is that every
denominator is now reconciled in public, the precision interval is
exact and honestly wide, the Tier 1 zero is proven reachable and
absent among classified rows with the 7 quarantined rows carried
as an explicit worst-case bound rather than assumed clean, and
slice frames (official, npm, median) state their units. Copy that quotes a rate without its
n/N and the corpus label fails the release gate.
