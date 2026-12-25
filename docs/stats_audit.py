#!/usr/bin/env python3
"""Phase 27 anti-hype statistical audit (aggregates only).

Verifies denominator reconciliation, attrition, stratified precision
(exact hypergeometric interval for the one sampled stratum; censuses
exact zero-width in the finite population; Wilson only as a
superpopulation reference on the non-census stratum), the Tier 1
quarantine worst-case bound, slice denominators/frames, median
quartiles, sensitivity rates, and a synthetic Tier 1 positive
control. Never prints a repository/package name, hash, or secret
value.
"""
import json
import math
import subprocess
import sys
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
F = json.loads((ROOT / "docs" / "frozen-numbers.json").read_text())
Z = 1.959963984540054


def wilson(k, n):
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 1), round(100 * min(1.0, c + h), 1)]


def wilson2(k, n):
    """Wilson 95% in percent, 2 decimals (Tier 1 small-rate bounds)."""
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return [round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)]


def pct(k, n):
    return round(100 * k / n, 2)


def main():
    errs = []
    cl, c, a = F["core_live"], F["corpus"], F["phase27_audit"]

    # 1. Denominator reconciliation: quarantine is the whole gap.
    classified = cl["tier0"] + cl["tier1_zero_click"] + cl["tier2"] + cl["clean"]
    if classified != a["classified_denominator"]:
        errs.append("classified denominator mismatch")
    if classified + cl["quarantine_excluded_from_rates"] != cl["snapshots"]:
        errs.append("classified + quarantine != core-live snapshots")
    if a["headline_denominator"] != cl["snapshots"]:
        errs.append("headline denominator not locked to core-live snapshots")
    # Attrition: extras out, then core nonlive out.
    if c["snapshots"] - a["attrition"]["extra_types"] != c["core_snapshots"]:
        errs.append("attrition corpus->core mismatch")
    if c["core_snapshots"] - a["attrition"]["core_nonlive"] != cl["snapshots"]:
        errs.append("attrition core->core-live mismatch")

    # 2. Stratified precision.
    ps = F["precision_strata"]
    for key in ("tier0_census", "wildcard_census", "other_tier2_sample"):
        s = ps[key]
        if s["tp"] + s["fp"] != s["adjudicated"]:
            errs.append(f"{key} tp+fp != adjudicated")
        if abs(s["weight_pct"] - round(100 * s["population"] / 216, 1)) > 0.05:
            errs.append(f"{key} weight mismatch")
    # Censuses: exact finite-population counts, zero-width interval,
    # and no Wilson interval may be attached to them.
    for key in ("tier0_census", "wildcard_census"):
        s = ps[key]
        if s["adjudicated"] != s["population"] or s["fp"] != 0:
            errs.append(f"{key} is not a complete zero-FP census")
        if s.get("exact95_finite_population_pct") != [100.0, 100.0]:
            errs.append(f"{key} exact interval not zero-width 100-100")
        if any(k.startswith("wilson") for k in s):
            errs.append(f"{key} carries a Wilson interval on a census")
    # Wilson retained only on the non-census stratum, labelled
    # superpopulation reference.
    o = ps["other_tier2_sample"]
    if wilson(o["tp"], o["adjudicated"]) != \
            o["wilson95_superpopulation_reference_pct"]:
        errs.append("other_tier2_sample Wilson reference mismatch")
    # Exact finite-population interval: total false positives K in the
    # sampled stratum (N=195, n=30, observed FP=1), hypergeometric
    # test inversion; censuses contribute 0 FP exactly.
    N, n, obs = 195, 30, 1

    def pmf(K, x):
        if x < 0 or x > K or n - x < 0 or n - x > N - K:
            return 0.0
        return comb(K, x) * comb(N - K, n - x) / comb(N, n)

    accepted = [K for K in range(N + 1)
                if sum(pmf(K, x) for x in range(obs + 1)) > 0.025
                and sum(pmf(K, x) for x in range(obs, n + 1)) > 0.025]
    # Combination: censuses contribute exactly 21 TP / 0 FP, so total
    # FP K is the sampled stratum's FP alone (no convolution needed);
    # precision = (216 - K) / 216.
    ci = [round(100 * (216 - max(accepted)) / 216, 1),
          round(100 * (216 - min(accepted)) / 216, 1)]
    if ci != a["precision_exact95_ci_pct"]:
        errs.append(f"exact precision CI {ci} != frozen")
    stratum_ci = [round(100 * (N - max(accepted)) / N, 1),
                  round(100 * (N - min(accepted)) / N, 1)]
    if stratum_ci != o["exact95_finite_population_pct"]:
        errs.append(f"sampled-stratum exact CI {stratum_ci} != frozen")
    est = 11 + 10 + 195 * 29 / 30
    if abs(round(100 * est / 216, 1) - ps["weighted_estimate_pct"]) > 0.05:
        errs.append("weighted precision estimate mismatch")

    # 3. Tier 1 zero vs quarantine attrition: classified rows are
    # exact in-corpus; quarantined rows are unverified (bodies not
    # tier-analysed), so the in-corpus statement is a worst-case
    # bound, and Wilson figures are superpopulation references only.
    tb = a["tier1_bounds"]
    quar = cl["quarantine_excluded_from_rates"]
    if tb["classified_snapshots"] != classified:
        errs.append("tier1 classified snapshots != classified denominator")
    if tb["classified_zero_click"] != cl["tier1_zero_click"]:
        errs.append("tier1 classified zero-click mismatch")
    if tb["quarantine_unverified_snapshots"] != quar:
        errs.append("tier1 quarantine snapshots mismatch")
    if tb["quarantine_tier1_verified_negative"] is not False:
        errs.append("quarantine must not be claimed Tier-1-verified")
    if abs(tb["worst_case_in_corpus_pct"]
           - round(100 * quar / cl["snapshots"], 2)) > 0.005:
        errs.append("tier1 worst-case in-corpus pct mismatch")
    if wilson2(0, classified)[1] != \
            tb["wilson95_superpopulation_upper_classified_pct"]:
        errs.append("tier1 Wilson superpopulation upper (classified) mismatch")
    if wilson2(quar, cl["snapshots"]) != \
            tb["wilson95_superpopulation_worst_case_pct"]:
        errs.append("tier1 Wilson superpopulation worst-case mismatch")

    # Slice frames: official breakdown sums to the all-frame slice;
    # npm 404 categories are disjoint packages; median IQR arithmetic.
    ob = a["official_frame_breakdown_snapshots"]
    if (ob["core_live"] + ob["core_nonlive"] + ob["extra_live"]
            + ob["extra_nonlive"]) != F["official_owner"]["snapshots"]:
        errs.append("official frame breakdown != all-frame snapshots")
    if ob["core_live"] != a["official_core_live"]["snapshots"]:
        errs.append("official core-live frame mismatch")
    if (ob["tier2_core_live"] + ob["tier2_core_nonlive"]
            + ob["tier2_extra"]) != F["official_owner"]["tier2"]:
        errs.append("official tier2 frame split mismatch")
    nb = a["npm_registry_404_packages"]
    if nb["dangling_claimable"] != F["npm"]["dangling_claimable"] \
            or nb["broken_scoped"] != F["npm"]["broken_scoped"] \
            or nb["denominator_packages"] != F["npm"]["unique_packages_checked"]:
        errs.append("npm frame counts mismatch")
    if nb["dangling_claimable"] + nb["broken_scoped"] != nb["disjoint_total"]:
        errs.append("npm disjoint total mismatch")
    for key in ("snapshot_weighted", "repo_weighted"):
        m = a["median_stars_quartiles"][key]
        if m["q3"] - m["q1"] != m["iqr"] or not m["q1"] <= m["median"] <= m["q3"]:
            errs.append(f"median {key} quartile arithmetic mismatch")
    if a["median_stars_quartiles"]["snapshot_weighted"]["median"] \
            != c["median_repo_stars"]:
        errs.append("snapshot median mismatch")
    if a["median_stars_quartiles"]["repo_weighted"]["median"] \
            != c["median_repo_stars_repo_weighted"]:
        errs.append("repo median mismatch")
    gc = a["phase27_gate_counts"]
    if gc["antidiff_nonboilerplate_overlap"] != 0 \
            or gc["antidiff_live_target_overlap"] != 0 \
            or gc["fixture_roundtrip_pass"] != gc["fixture_roundtrip_total"]:
        errs.append("phase27 gate counts not zero-failure")

    # 4. Sensitivity rates recomputed from frozen counts.
    s = a["sensitivity_pct"]
    checks = {
        "tier0_classified_denominator": pct(cl["tier0"], classified),
        "tier2_classified_denominator": pct(cl["tier2"], classified),
        "tier2_bucket_5_99": pct(13, cl["bucket_n"]["5-99"]),
        "tier2_bucket_100_999": pct(87, cl["bucket_n"]["100-999"]),
        "tier2_bucket_1000plus": pct(105, cl["bucket_n"]["1000+"]),
        "tier0_content_weighted": pct(11, cl["unique_content"]),
        "tier2_content_weighted": pct(179, cl["unique_content"]),
        "tier0_repo_weighted": pct(11, cl["repos"]),
        "tier2_repo_weighted": pct(159, cl["repos"]),
        "official_all_frame_tier2": pct(F["official_owner"]["tier2"],
                                         F["official_owner"]["snapshots"]),
        "official_core_live_tier2": pct(a["official_core_live"]["tier2"],
                                        a["official_core_live"]["snapshots"]),
    }
    for k, v in checks.items():
        if abs(s[k] - v) > 0.005:
            errs.append(f"sensitivity {k}: {s[k]} != {v}")

    # Tier 1 positive control: same synthetic capable config must route
    # unknown -> not Tier 1, explicit wildcard -> Tier 1, empty
    # allowlist -> not Tier 1. Aggregate tier labels only.
    node = subprocess.run(
        ["node", "-e", """
const fs=require('fs');
const core=require(process.argv[1]+'/packages/core/dist/index.js');
const f=JSON.parse(fs.readFileSync(process.argv[1]+
  '/research/phase5/fixtures/11-trifecta-capable.json','utf8'));
const run=m=>{const c=structuredClone(f.config);m(c);
  return core.analyze({config:c}).tier};
console.log([
  run(()=>{}),
  run(c=>{for(const s of Object.values(c.mcpServers))s.autoApprove=['*']}),
  run(c=>{for(const s of Object.values(c.mcpServers))s.autoApprove=[]}),
].join(' '));
""", str(ROOT)], capture_output=True, text=True, timeout=120)
    got = node.stdout.strip()
    if got != "clean tier1 clean":
        errs.append(f"Tier 1 positive control routing: {got!r}")

    if errs:
        for e in errs:
            print(f"FAIL stats-audit: {e}")
        return 1
    print(f"denominator: classified {classified} + quarantine "
          f"{cl['quarantine_excluded_from_rates']} = {cl['snapshots']} "
          f"(headline rates locked to {cl['snapshots']})")
    print(f"precision: weighted {ps['weighted_estimate_pct']}% exact95 "
          f"{ci[0]}-{ci[1]}% (finite population; censuses exact "
          f"zero-width; Wilson superpopulation reference on sampled "
          f"stratum only)")
    print(f"tier1: 0/{classified} classified exact in-corpus + "
          f"{quar} quarantined unverified; worst case "
          f"{quar}/{cl['snapshots']} = {tb['worst_case_in_corpus_pct']:.2f}% "
          f"in-corpus; Wilson superpopulation upper classified "
          f"{tb['wilson95_superpopulation_upper_classified_pct']:.2f}%, "
          f"worst-case {tb['wilson95_superpopulation_worst_case_pct'][1]:.2f}%")
    print("Tier 1 positive control: unknown=clean wildcard=tier1 "
          "empty-allowlist=clean")
    print("stats-audit: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
