# Unfurl (Phase 37)

Canonical: https://omnilertlab.github.io/agent-killcam/ (trailing slash is the
final 200 URL; GitHub Pages 301-redirects the no-slash path to it — og:url and
rel=canonical both use the final URL, og:image is absolute HTTPS served
directly with no redirect hop). og.png is 1200x630, a native frame of the
Phase 29 clip (watermark visible, "0 bytes out"), <1MB.
Description carries the exact qualified claim (Tier 1 0/3,478 classified
+ 7 quarantined; Tier 2 205/3,485; popular-repo-biased) — never unqualified.
X uses twitter:card summary_large_image; Slack/Discord read OpenGraph.
Verified locally by test/og.test.mjs crawler simulation (Twitterbot,
Slackbot, Discordbot user agents against a local static server: page and
image both 200, correct content types). Live unfurl check is owed at
Phase 45 after Pages deploy (leak lock: nothing published yet).
Neon Phase 42 clarifications: hero budget is <8MB (not KB); load test hit
the canonical payload locally, not a 301 stub; Pages cache headers are
platform-set (see cdn-cache.md) — OG image URL is version-stable, bump the
filename if the image ever changes to defeat stale unfurl caches.

Positioning (Mehrshad 2026-12-25, killer-for-stars, honest): edge is the
cinematic 60fps killcam replay + fix proof (47B -> blocked 0B) and exact
autopsy denominators, vs scanners that list findings. No only/first/unique/
best claims anywhere in OG copy (test-asserted).
