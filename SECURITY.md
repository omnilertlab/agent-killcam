# Security policy

## Reporting a vulnerability

Please report privately through GitHub Private Vulnerability Reporting:
<https://github.com/omnilertlab/agent-killcam/security/advisories/new>

Do not open a public issue for a vulnerability, and never paste a real
secret, token or credential into an issue, discussion or pull request.
Redact values; key names and shapes are enough to reproduce.

We aim to acknowledge within 7 days and to ship or document a fix
within 90 days of a confirmed report, sooner for anything that leaks
secrets or executes code.

## Scope

In scope: the CLI, core/parsers, the GitHub Action, the web app, and
the shield generator — anything that could leak a secret value,
execute untrusted input, misreport a tier (especially upgrading
approval-unknown to zero-click, or calling an incomplete scan clean),
or break the offline-by-default guarantee.

Out of scope: findings in third-party configs you scan (report those
to their owners), and the synthetic honeypot fixtures, which contain
only canary values by design.

## Guarantees we hold ourselves to

- Offline by default; network only behind explicit opt-in flags.
- Secret values are never echoed in output, diffs, traces or exports.
- Approval-unknown is never upgraded to zero-click; an incomplete
  scan is never reported clean.
- Replays are synthetic and watermarked; the watermark cannot be
  disabled.
- Releases publish from GitHub Actions with npm OIDC provenance and
  no long-lived npm token (see `docs/release.md`).
