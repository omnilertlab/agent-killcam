# README shield

Generate the SVG from a real scan and commit it next to your README;
regenerate it in CI (the GitHub Action can fail the build on findings).

```sh
npx agent-killcam@0.1.0 scan . --shield > agent-killcam-shield.svg
npx agent-killcam@0.1.0 scan . --shield-md
# [![agent-killcam: 0 lethal chains](agent-killcam-shield.svg)](https://github.com/omnilertlab/agent-killcam)
```

Honest by construction: green `0 lethal chains` only for a complete
scan with zero tier-0/tier-1/tier-2 findings. Tier-1 shows red
`N lethal chain(s)`, tier-0 orange, mutable defaults yellow,
approval-unknown capability blue (never upgraded to zero-click, never
hidden), and a truncated scan grey `scan incomplete` — never clean.
The SVG is self-contained (no script, no external references) with its
own dark label panel, so it reads on GitHub light and dark themes.
The snippet links only the canonical repo. `--fix` prints the snippet
for the after-fix counts; the web scorecard copies/downloads the same
shield locally. A shields.io endpoint JSON shape is available from the
core `shieldEndpoint()` for Action-published endpoint files.
