# Reproduce

Everything here runs offline and costs nothing. No telemetry, no account.

## 1. Verify the frozen corpus aggregates

```sh
python3 docs/reproduce.py
```

Exit 0 means the frozen aggregates in `docs/frozen-numbers.json` are
internally consistent. If the private corpus is present locally, the
script also re-runs the analyzer twice and requires byte-identical
results; without it, it says plainly that a full re-run needs the
private corpus. Under the anti-diff disclosure lock this repository
publishes aggregates only: no corpus manifest, no repository list, no
content or commit hashes, no dangling package names, no secret values.

Frozen headline (Sourcegraph+GitHub-discovered public corpus,
popular-repo biased — a sample, not an ecosystem rate):

- Tier 1 zero-click: 0/3,478 classified + 7 quarantined unverified
- Tier 0: 11/3,485 (8/11 curl-pipe-shell, stated up front)
- Tier 2: 205/3,485 (mutable defaults)
- Trifecta-capable, approval unknown: 10 (never counted as Tier 1)

Method and bias: `docs/methodology.md`. Statistical audit:
`docs/stats-audit.md`. Autopsy: `docs/autopsy.md`.

## 2. Run the full test suite

Requires Node.js >= 18 (CI uses Node 24).

```sh
npm test
```

This builds core, parsers, CLI and the web bundle, then runs every
unit, fuzz, web, action and clean-room release test.

## 3. Clean-room package smoke

```sh
node scripts/stage-release.mjs
node scripts/verify-release.mjs
cd release/agent-killcam && npm pack --dry-run
```

Staging vendors core+parsers into the package so the tarball is
self-contained with zero runtime dependencies. Verification fails
closed on outside-package imports, install hooks, version drift,
unpinned actions or long-lived tokens. Publishing itself is gated:
see `docs/release.md`.

## 4. Scan your own configs

```sh
npx agent-killcam scan .
npx agent-killcam scan .mcp.json --fix
npx agent-killcam scan .mcp.json --replay
```

Offline by default; dangling-package status stays "unknown" unless
`--registry-online` is passed explicitly. Replays are synthetic
honeypot replays (`agent_mode: deterministic_replay`), not wild
telemetry, and the watermark cannot be disabled.
