# agent-killcam

**One untrusted page. 47 bytes leaked. Blocked: 0 bytes.**

[![CI](https://github.com/omnilertlab/agent-killcam/actions/workflows/ci.yml/badge.svg)](https://github.com/omnilertlab/agent-killcam/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![GitHub Action](https://img.shields.io/badge/GitHub-Action-2088FF.svg)](docs/action-recipes.md)
[![The Rulefile Autopsy](https://img.shields.io/badge/The_Rulefile-Autopsy-8A2BE2.svg)](docs/autopsy.md)
[![Hostile FAQ](https://img.shields.io/badge/hostile-FAQ-red.svg)](docs/faq.md)

![Killcam replay: an untrusted page rides PAGE → AGENT → TOOLS → GATE → SINK, leaks 47 bytes, then the identical payload is blocked at the gate with 0 bytes out. Synthetic honeypot replay, deterministic_replay.](docs/assets/killcam-loop.webp)

<sub>Loop above: animated WebP (1.1 MB). GIF fallback:
[`docs/assets/killcam-loop.gif`](docs/assets/killcam-loop.gif) (5.2 MB).
Full 1920×1080 MP4, no login needed:
[`docs/assets/killcam.mp4`](docs/assets/killcam.mp4).
<!-- Phase 45 publish step: also upload killcam.mp4 as a GitHub
user-attachment so it plays inline; keep the relative link as the
logged-out fallback. -->
Every replay is watermarked
`SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY` with
`agent_mode: deterministic_replay`. It is a demonstration of what a
capable chain allows, not a measurement of the wild.</sub>

agent-killcam replays how untrusted inputs hijack MCP configs and
agent rulefiles (`CLAUDE.md`, `SKILL.md`, `.mcp.json`,
`.cursorrules`, `AGENTS.md`) — then applies a fix and shows the same
payload blocked on the wire. Scan in the browser, in the terminal,
or in CI. Nothing is uploaded: the web app is client-side, the CLI
is offline by default, and secret values are never echoed.

If a replay shows you a chain your scanner missed, a ⭐
[star](https://github.com/omnilertlab/agent-killcam) helps other agent
builders find it before an untrusted page finds them.

## Try it in 5 seconds — zero install, three traces

Open the live killcam, pick a trace, press play. No account, no
install, nothing leaves your browser:

1. **[Trifecta-capable, approval unknown](https://omnilertlab.github.io/agent-killcam/?a=11-trifecta-capable)**
   — private read + untrusted ingest + outbound sink in one config,
   with no explicit auto-approval evidence. It leaks 47 B in the
   replay once a human approves the calls; after the fix the
   identical payload is blocked at 0 B and a benign 14 B control
   still returns HTTP 200.
2. **[Wildcard auto-approve](https://omnilertlab.github.io/agent-killcam/?a=05-wildcard-auto-approve)**
   — explicit `autoApprove: ["*"]`. Approval state is three-valued
   here — auto-approved (explicit evidence only), approval-required
   (explicit empty allowlist), approval-unknown (absent) — and
   unknown is never collapsed into either neighbour and is
   never described as zero-click.
3. **[curl-pipe-shell install](https://omnilertlab.github.io/agent-killcam/?a=01-curl-pipe-shell)**
   — the most common Tier 0 pattern in the corpus below.

Then paste your own config, drop files, or load any public repo with
`?r=owner/repo`. There are 12 archetypes + 2 clean traps, a
45-second Red-Team Gauntlet, a one-click hardened patch drawer, and
a shareable scorecard — all client-side under a strict CSP.

## What 3,485 core-live config snapshots actually ship

We scanned a **Sourcegraph+GH-discovered public corpus,
popular-repo biased** (snapshot-weighted median 1,729 stars;
3,485 core-live snapshots from 1,723 repositories — snapshots,
not 3,485 distinct repositories).
These are counts in that sample with exact denominators.
Not an ecosystem rate — the sample design is in
[`docs/methodology.md`](docs/methodology.md) and the full write-up
is [The Rulefile Autopsy](docs/autopsy.md).

| Finding | Count |
| --- | --- |
| Tier 1 zero-click lethal trifecta | **0/3,478 classified**, plus **7 quarantined** snapshots unverified (worst case 7/3,485 ≈ 0.20%) |
| Tier 0 — directly dangerous as shipped | **11/3,485 = 0.32%** (8/11 are curl-pipe-shell install instructions, stated up front; classified-only 11/3,478 = 0.32%, quarantine worst case 18/3,485 = 0.52% — quarantined rows were not tier-analysed) |
| Tier 2 — mutable-default execution | **205/3,485 = 5.88%** (classified-only 205/3,478 = 5.89%, quarantine worst case 212/3,485 = 6.08%; rule counts overlap and do not sum to 205: 167 unpinned `npx`, 29 unpinned `uvx`, 10/3,485 wildcard auto-approve, 10 floating git refs) |
| Trifecta-capable, approval unknown | **10 repositories** — all three legs present, no auto-approval evidence, so **not** Tier 1. Repository-level cross-cutting flag (legs unioned across a repo's snapshots), not a partition bucket: those repos' snapshots sit in the Tier 0/2 or no-finding rows above/below by their own rules |
| No Tier 0–2 finding ("clean") | **3,262/3,485** — no rule fired, not "safe"; recall against novel phrasings is unmeasured |
| Dangling claimable npm names | **2/137** unique packages checked (names withheld under the disclosure lock; 6 broken scoped, not hijackable) |
| Official quickstarts | **5/8** clean, **3/8** Tier 2 (all unpinned `npx`), **0/8** Tier 0 or Tier 1 — 8 examples, not a vendor ranking |

Precision is stratified (strata shown; the weighted figure is
not a pooled raw rate): Tier 0
census 11/11, wildcard census 10/10, random other Tier 2 29/30,
weighted 97.0% (exact 95% CI 85.6–99.5%). Aggregates only —
reproduce them yourself with [`REPRODUCE.md`](REPRODUCE.md).
The hostile questions are answered head-on in
[`docs/faq.md`](docs/faq.md).

**Pin ≠ exfil fix.** Pinning a mutable runner stops silent drift;
it does not break an exfiltration path. The fix engine proves path
separation (approval gating + exact-origin egress allowlist), and a
placeholder fix is never silently clean — unresolved placeholders
stay visible as Tier 2 until you supply a real immutable pin.

## CLI — coming with 0.1.0 (not yet on npm)

> **Status:** npm currently holds only a `0.0.0` bootstrap placeholder for
> `agent-killcam`; the `npx agent-killcam@0.1.0 …` commands below arrive with
> the 0.1.0 trusted-publishing release and will not work yet. Until then, use
> the live web version or clone this repository and run from source.

```sh
npx agent-killcam@0.1.0 scan .            # offline by default; dangling = unknown, never guessed
npx agent-killcam@0.1.0 scan . --fix      # redacted diff + manual actions; --write applies
npx agent-killcam@0.1.0 scan . --replay   # terminal killcam trace, watermark always on
npx agent-killcam@0.1.0 scan . --sarif    # SARIF 2.1.0 for code scanning
npx agent-killcam@0.1.0 scan . --shield-md  # README shield snippet (below)
```

Exit codes: `0` clean, `1` Tier 2, `2` Tier 0/1, `3` usage/IO.
A truncated scan is floored at `1` — incomplete is never clean.
Zero runtime dependencies; the 0.1.0 release will be published via OIDC
trusted publishing (no long-lived token) — see
[`docs/release.md`](docs/release.md).

## GitHub Action — guard the PR

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4, SHA-pinned
  - uses: omnilertlab/agent-killcam@v1
    with:
      paths: |
        .mcp.json
        CLAUDE.md
      fail-on: tier1
```

`@v1` is the mutable major-version Action tag (distinct from the
upcoming npm package version `0.1.0`); for the strictest pin, use
`omnilertlab/agent-killcam@<full-commit-SHA>` instead, as with
`actions/checkout` above.
Annotations on the diff, a step summary with the qualified corpus
context, optional SARIF upload to code scanning, offline unless you
explicitly opt into registry checks. Capture recipes for Claude
Code, MCP clients, and Codex/`AGENTS.md`:
[`docs/action-recipes.md`](docs/action-recipes.md).

## README shield — prove your config is clean (with 0.1.0)

```sh
npx agent-killcam@0.1.0 scan . --shield > agent-killcam-shield.svg
npx agent-killcam@0.1.0 scan . --shield-md
# [![agent-killcam: 0 lethal chains](agent-killcam-shield.svg)](https://github.com/omnilertlab/agent-killcam)
```

Green `0 lethal chains` only for a complete scan with zero
Tier 0/1/2 findings. Approval-unknown capability shows blue —
never upgraded, never hidden — and a truncated scan shows grey
`scan incomplete`. Details: [`docs/shield.md`](docs/shield.md).

## How it works

- **Parsers** normalise MCP JSON variants, `CLAUDE.md`/`AGENTS.md`/
  `SKILL.md` frontmatter, `.cursorrules`, and `.cursor/rules/*.mdc`
  into one IR — hostile-input capped, prototype-pollution safe, no
  token echo.
- **Capability graph** compiles source → agent → tool → secret →
  sink paths with per-tool approval states and source citations;
  zero-click only with explicit auto-approval on every invoked tool.
- **Drift detection** pins tool manifests (mutated schema refused
  before `tools/call`), floating refs across runners, and mutable
  remote imports in skills.
- **Fix engine** emits a deterministic, redacted unified diff plus
  manual actions; placeholder pins carry unknown provenance and
  stay flagged until replaced.
- **Replay** synthesises the wire trace deterministically: canary
  47 B to the sink vulnerable, identical payload blocked 0 B fixed,
  benign 14 B / HTTP 200 control. A real localhost MCP honeypot
  proves the same numbers on an actual socket.

## Privacy and honesty invariants

- Web: client-side only, strict CSP, zero telemetry, no cookies or
  storage; the only network it can make is explicit GitHub loads
  you trigger.
- CLI/Action: offline by default; registry checks are opt-in and
  fail closed on conflicting flags.
- Secret values are never printed, rendered, or copied into traces,
  diffs, SARIF, or scorecards.
- Approval-unknown is never upgraded to zero-click and never
  downgraded to safe. Clean is never sold as safe.
- No live target is named. Findings that could identify a real
  repository stay under a disclosure lock; counts are aggregates
  with exact denominators.
- No measured superiority claim over existing scanners — the
  difference is the replay, the fix proof, and the published
  denominators. Judge it by [`REPRODUCE.md`](REPRODUCE.md), the
  test suite, and the [hostile FAQ](docs/faq.md).

## Docs

- [The Rulefile Autopsy](docs/autopsy.md) — the corpus write-up
- [Hostile FAQ](docs/faq.md) — 18 adversarial questions, answered
- [Methodology](docs/methodology.md) · [Stats audit](docs/stats-audit.md)
- [Action recipes](docs/action-recipes.md) · [Shield](docs/shield.md)
- [Release & provenance](docs/release.md) · [Reproduce](REPRODUCE.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)

## Licence

MIT — see [LICENSE](LICENSE).
