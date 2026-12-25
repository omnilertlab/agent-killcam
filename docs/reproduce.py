#!/usr/bin/env python3
"""Reproduce the frozen corpus numbers (Phase 26).

Anti-diff lock: this script never prints a digest, a repository name, a
package name, or a secret value. It compares digests internally only.

Modes:
  - Private corpus present (research/corpus + frozen npm cache): re-run
    research/analyze.py twice, require both runs and the frozen
    research/phase4/summary.json to be byte-identical, and require the
    summary aggregates to match docs/frozen-numbers.json. Every file
    the analyzer touches is snapshotted first and restored afterwards,
    so reproduction is non-destructive.
  - Corpus absent (public bundle under the disclosure lock): verify the
    frozen aggregates in docs/frozen-numbers.json are internally
    consistent, and say plainly that a full re-run needs the private
    corpus.

Exit 0 = reproduced/consistent, 1 = mismatch, 2 = setup problem.
"""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROZEN = json.loads((ROOT / "docs" / "frozen-numbers.json").read_text())
SUMMARY = ROOT / "research" / "phase4" / "summary.json"
# Files analyze.py may write; snapshotted and restored around each run.
TOUCHED = [
    SUMMARY,
    ROOT / "research" / "phase4" / "RESULTS.md",
    ROOT / "research" / "phase4" / "findings.jsonl",
    ROOT / "research" / "phase4" / "audit100.csv",
    ROOT / "research" / "phase4" / "npm_cache.json",
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_frozen_consistency() -> list:
    """Arithmetic that must hold inside the frozen aggregate table."""
    errs = []
    c, cl = FROZEN["corpus"], FROZEN["core_live"]
    if sum(c["by_type"].values()) != c["snapshots"]:
        errs.append("by_type does not sum to corpus snapshots")
    if c["live"] + c["nonlive"] != c["snapshots"]:
        errs.append("live + nonlive != snapshots")
    if cl["tier0"] + cl["tier1_zero_click"] + cl["tier2"] + cl["clean"] \
            + cl["quarantine_excluded_from_rates"] != cl["snapshots"]:
        errs.append("core-live tiers + quarantine != core-live snapshots")
    if sum(cl["bucket_n"].values()) != cl["snapshots"]:
        errs.append("star buckets do not sum to core-live snapshots")
    if sum(cl["tier0_by_bucket"].values()) != cl["tier0"]:
        errs.append("tier0 by bucket does not sum to tier0")
    t0_rules = sum(cl["rules_snapshots"][r] for r in (
        "curl_pipe_shell", "mutable_remote_import",
        "dangling_npm_claimable", "plaintext_secret_env"))
    if t0_rules != cl["tier0"]:
        errs.append("tier0 rule snapshots do not sum to tier0")
    ps = FROZEN["precision_strata"]
    pop = sum(ps[k]["population"] for k in
               ("tier0_census", "wildcard_census", "other_tier2_sample"))
    if pop != cl["tier0"] + cl["tier2"]:
        errs.append("precision strata population != tier0 + tier2")
    return errs


def check_summary_against_frozen(summary: dict) -> list:
    errs = []
    cl = FROZEN["core_live"]
    tiers = summary["tiers"]["core_live"]
    pairs = [
        ("core-live snapshots", summary["totals"]["core_live"]["snapshots"], cl["snapshots"]),
        ("tier0", tiers["tier0"]["snapshots"], cl["tier0"]),
        ("tier1", tiers["tier1"]["snapshots"], cl["tier1_zero_click"]),
        ("tier2", tiers["tier2"]["snapshots"], cl["tier2"]),
        ("clean", tiers["clean"]["snapshots"], cl["clean"]),
        ("quarantine core-live", tiers["quarantine_unverified"]["snapshots"],
         cl["quarantine_excluded_from_rates"]),
        ("capable approval-unknown", summary["trifecta_repos"]["capable_core_live"],
         cl["trifecta_capable_approval_unknown_repos"]),
        ("zero-click", summary["trifecta_repos"]["zero_click_core_live"], 0),
        ("corpus snapshots", summary["totals"]["full"]["snapshots"],
         FROZEN["corpus"]["snapshots"]),
        ("live", summary["path_class"]["live"], FROZEN["corpus"]["live"]),
        ("nonlive", summary["path_class"]["nonlive"], FROZEN["corpus"]["nonlive"]),
        ("quarantine total", summary["secret_flagged_quarantined"],
         FROZEN["quarantine_total"]),
        ("npm checked", summary["npm"]["unique_packages_checked"],
         FROZEN["npm"]["unique_packages_checked"]),
        ("official snapshots", summary["totals"]["official_owner"]["snapshots"],
         FROZEN["official_owner"]["snapshots"]),
        ("official tier2", summary["tiers"]["official_owner"]["tier2"]["snapshots"],
         FROZEN["official_owner"]["tier2"]),
    ]
    for label, got, want in pairs:
        if got != want:
            errs.append(f"{label}: summary {got} != frozen {want}")
    for rule, want in cl["rules_snapshots"].items():
        got = summary["rules"][rule]["core_live"]["snapshots"]
        if got != want:
            errs.append(f"rule {rule}: summary {got} != frozen {want}")
    return errs


def run_analyzer_once(snapshot: dict) -> bytes:
    """Run analyze.py, return the summary bytes it produced, restore files."""
    try:
        r = subprocess.run(
            [sys.executable, str(ROOT / "research" / "analyze.py")],
            capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            # Analyzer stderr may name local paths only; keep last line, no content.
            tail = (r.stderr or r.stdout).strip().splitlines()
            raise RuntimeError(f"analyzer exit {r.returncode}: {tail[-1][:200] if tail else ''}")
        return SUMMARY.read_bytes()
    finally:
        for path, data in snapshot.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(data)


def main() -> int:
    errs = check_frozen_consistency()
    if errs:
        for e in errs:
            print(f"FAIL frozen-consistency: {e}")
        return 1
    print("frozen aggregates: internally consistent")

    corpus = ROOT / "research" / "corpus"
    if not (corpus / "index.jsonl").exists() or not SUMMARY.exists():
        print("private corpus not present (disclosure lock): full re-run "
              "skipped; frozen-table consistency verified only")
        return 0

    snapshot = {p: (p.read_bytes() if p.exists() else None) for p in TOUCHED}
    frozen_digest = digest(snapshot[SUMMARY])
    try:
        run1 = run_analyzer_once(snapshot)
        run2 = run_analyzer_once(snapshot)
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        print(f"FAIL reproduce: {e}")
        return 1
    if digest(run1) != digest(run2):
        print("FAIL reproduce: two analyzer runs differ (non-deterministic)")
        return 1
    print("analyzer: two runs byte-identical (digest compared, not printed)")
    if digest(run1) != frozen_digest:
        print("FAIL reproduce: re-run summary differs from frozen summary")
        return 1
    print("analyzer: re-run matches frozen summary byte-for-byte")
    errs = check_summary_against_frozen(json.loads(run1))
    if errs:
        for e in errs:
            print(f"FAIL frozen-match: {e}")
        return 1
    print("summary aggregates match docs/frozen-numbers.json "
          f"(core-live n={FROZEN['core_live']['snapshots']}, "
          f"tier0 {FROZEN['core_live']['tier0']}, "
          f"tier1 {FROZEN['core_live']['tier1_zero_click']}, "
          f"tier2 {FROZEN['core_live']['tier2']})")
    print("reproduce: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
