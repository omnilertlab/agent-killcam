## What and why

<!-- One concern. Note any tier/approval semantics touched. -->

## Checks

- [ ] `npm test` green
- [ ] `packages/*/dist` rebuilt and committed if `src` changed (Action runs dist from checkout)
- [ ] No real secrets, corpus snapshots, repo lists or hashes added
- [ ] Offline-by-default preserved; new network only behind explicit opt-in + test
- [ ] Approval-unknown never upgraded; incomplete scan never clean
