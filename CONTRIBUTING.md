# Contributing

Thanks for helping. Small, honest, well-tested changes win.

## Ground rules

- English only in code, docs, issues and commits.
- Never commit a real secret, token, corpus snapshot, repository list
  or content hash. Fixtures are synthetic canaries only. The firewall
  gate (`research/phase5/gate.sh docs`) must stay at 0 hits.
- Honesty invariants are not negotiable: approval-unknown is never
  zero-click, an incomplete scan is never clean, placeholder pins stay
  visibly unresolved, and corpus rates always carry exact n/N plus
  the popular-repo-biased sample label.
- Offline by default: no new network calls without an explicit
  opt-in flag and a test proving the default path stays offline.
- Zero runtime dependencies. Dev tooling stays pinned.

## Workflow

```sh
npm test          # builds everything, runs the full suite
```

`packages/*/dist` is committed on purpose: the composite GitHub
Action runs the bundled CLI straight from a checkout, with no build
step and no network fetch. If you change `packages/*/src`, rebuild
(`npm run build`) and commit the refreshed `dist` in the same PR;
CI fails on drift.

## Pull requests

- One concern per PR; describe the tier/approval semantics you touched.
- Add or update tests for behaviour changes, including hostile-input
  cases for anything that parses configs.
- False-positive reports are gold: include a minimal redacted config
  (values removed) that reproduces the finding.

## Discussions

Questions and ideas belong in GitHub Discussions; bugs and
false positives belong in issues. Security reports go through
`SECURITY.md`, never public issues.
