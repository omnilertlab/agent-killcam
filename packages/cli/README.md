# agent-killcam CLI

Terminal front end for the killcam core: scan MCP configs and agent
rulefiles, show the deterministic hardened patch, replay the synthetic
honeypot trace, and emit JSON or SARIF for CI.

```sh
npx agent-killcam scan .                 # directory scan
npx agent-killcam scan .mcp.json --fix   # show hardened patch (display diff)
npx agent-killcam scan .mcp.json --fix --write # apply the patch in place
npx agent-killcam scan CLAUDE.md --replay
cat .mcp.json | npx agent-killcam scan - --json
npx agent-killcam scan . --sarif > killcam.sarif
```

## Offline by default

No network access unless `--registry-online` is passed explicitly.
Offline, dangling-package status is reported as unknown and never
guessed. With `--registry-online`, package existence is checked
against the npm registry (a 404 means the name may be claimable,
subject to npm's similarity policy).

## Replay honesty

`--replay` renders the deterministic synthetic trace. Every replay
carries the watermark `SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY`
and `agent_mode: deterministic_replay`; no flag can disable it.
Approval-unknown chains are labelled as such, never as zero-click.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | clean (capable-only tier-3 markers do not fail) |
| 1 | tier2 findings (mutable-default execution) or truncated scan |
| 2 | tier0/tier1 findings |
| 3 | usage or IO error |

Directory scans pick up `.mcp.json`, `mcp.json`, `CLAUDE.md`,
`AGENTS.md`, `SKILL.md`, `.cursorrules` and `.cursor/rules/*.mdc`,
capped at 512 files, 1MB per file, depth 12. Symlinks are never
followed. Colour honours `NO_COLOR` and `--no-color`.

Monorepo note: this package imports core/parsers by relative path
until the publish bundle phase; the published `npx agent-killcam`
package will be self-contained.
