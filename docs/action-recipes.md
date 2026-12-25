# agent-killcam GitHub Action — capture recipes

Guard the agent configs a PR touches. The Action scans offline by
default (dangling-package status stays unknown, never guessed),
annotates findings on the PR diff, writes a step summary, and fails
at your chosen tier. Corpus context in every summary stays qualified:
Tier 1 zero-click 0/3,478 classified (+7 quarantined unverified),
Tier 0 11/3,485, Tier 2 205/3,485, popular-repo-biased sample.

## Minimal PR guard

```yaml
name: agent-killcam
on: [pull_request]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: omnilertlab/agent-killcam@v1
        with:
          paths: |
            .mcp.json
            CLAUDE.md
            AGENTS.md
          fail-on: tier1
```

## Claude Code capture

Commit the project-scoped files Claude Code actually loads, then guard
them — user-scoped `~/.claude.json` never belongs in a repo:

```yaml
name: agent-killcam
on: [pull_request]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: omnilertlab/agent-killcam@v1
        with:
          paths: |
            .mcp.json
            CLAUDE.md
            .claude/skills
          fail-on: tier2
```

Capture check locally before committing: `claude mcp list` shows the
servers your `.mcp.json` declares; anything it lists that the file
does not declare came from user scope and is out of PR guard reach —
say so in review rather than claiming coverage.

## MCP capture (any client)

Point `paths` at every committed MCP config variant in the repo
(`.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
Directory paths are scanned recursively for known config/rulefile
names. Add `registry-online: "true"` **and** `offline: "false"` only if you
accept a network call to the npm registry to resolve dangling-package
status — `registry-online` with the default `offline: "true"` fails
closed, never silently networks.

```yaml
name: agent-killcam
on: [pull_request]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: omnilertlab/agent-killcam@v1
        with:
          paths: |
            .mcp.json
            mcp.json
            .cursor/mcp.json
            .vscode/mcp.json
          fail-on: tier1
```

## Codex / AGENTS.md capture

```yaml
name: agent-killcam
on: [pull_request]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: omnilertlab/agent-killcam@v1
        with:
          paths: |
            AGENTS.md
            .codex/config.toml
          fail-on: tier1
```

Rulefiles are scanned for mutable remote imports and curl-pipe-shell
install lines; approval state absent from the file is reported as
approval-unknown, never upgraded to zero-click.

## SARIF to code scanning

```yaml
name: agent-killcam
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: omnilertlab/agent-killcam@v1
        with:
          paths: "."
          fail-on: never
          sarif-file: agent-killcam.sarif
          upload-sarif: "true"
```

Upload is opt-in and skipped unless both `sarif-file` is set and
`upload-sarif` is `"true"`. Findings never include secret values —
evidence is redacted at the source.
