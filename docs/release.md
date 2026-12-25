# Release: npm OIDC provenance (Phase 33, build only)

Nothing is published in this phase. Publish happens only at the
Phase 45 gate, after Carbon PUBLISH APPROVED, by pushing a `v*` tag.

## Shape

- `scripts/stage-release.mjs` stages a self-contained package into
  `release/agent-killcam/` (gitignored): CLI `dist/` + `bin/`, vendored
  `vendor/core` + `vendor/parsers` (the monorepo CLI imports sibling
  packages; staging rewrites those imports inside the package), MIT
  `LICENSE`, README. Zero runtime dependencies, no install hooks.
- `scripts/verify-release.mjs` fails closed on outside-package imports,
  runtime deps, install hooks, version drift vs the CLI `VERSION`,
  missing `publishConfig.provenance`, unpinned actions, any long-lived
  npm token reference, or `id-token: write` outside the publish job.
- `.github/workflows/release.yml`: `workflow_dispatch` defaults to
  dry-run (`npm pack --dry-run` after tests + stage + verify); the
  publish job runs only on a `v*` tag (or explicit `dry_run: false`),
  with `permissions: contents: read` + `id-token: write` and
  `npm publish --provenance --access public`. Actions are SHA-pinned.
  There is no `NPM_TOKEN`/`NODE_AUTH_TOKEN` anywhere: npm trusted
  publishing exchanges the GitHub OIDC id-token, and `--provenance`
  attaches the SLSA build attestation.

## Owner step at publish time (Phase 45, not before)

Register the trusted publisher on npmjs.com for package
`agent-killcam`: GitHub Actions, repository
`omnilertlab/agent-killcam`, workflow `release.yml`. Until that exists
the publish job cannot authenticate — by design, so no accidental or
early publish is possible. Do not create a long-lived npm token as a
fallback.

## Verify after publish

```sh
npm view agent-killcam dist.attestations
# in a project that installs it:
npm audit signatures
npx agent-killcam --help   # clean-room smoke
```

Socket.dev score can only be measured once the package exists on npm;
it is checked at Phase 43/45, not claimed here.

## Phase 34 hygiene carries

- Workflow runs Node 24 and fails closed below npm 11.5.1 (OIDC
  trusted publishing floor); staged `repository.url` must match
  `git+https://github.com/omnilertlab/agent-killcam.git` exactly.
- The publish job uses the protected `npm-publish` environment.
  Owner step at Phase 45: create that environment with a required
  reviewer, so manual `dry_run: false` dispatch cannot skip approval.
  Manual publish must also state `publish_version` exactly;
  `scripts/tag-parity.mjs` refuses any tag/version mismatch.
- Owner steps at Phase 45 (repo settings, not code): enable
  Discussions (templates in `.github/DISCUSSION_TEMPLATE/`) and
  Private Vulnerability Reporting (linked from `SECURITY.md`).
