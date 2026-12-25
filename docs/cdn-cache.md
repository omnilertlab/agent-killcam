# Traffic-spike / CDN cache plan

Static only: GitHub Pages serves `web/` (index + app.js + style.css);
README hero assets live in `docs/assets/`. No backend, no telemetry,
no cookies — a spike is a CDN cache-hit problem, not a server problem.

## Budgets (test-enforced, `test/perf.test.mjs`)
- `web/app.js` gzip < 120 KB (actual ~67 KB); index+css gzip < 20 KB.
- Hero loop WebP and GIF each < 8 MB (actual 1.1 MB / 5.2 MB).
- No analytics/telemetry scripts, no external JS/CSS in the shell.

## Cache policy
GitHub Pages sets its own cache headers (10 min HTML, CDN-cached
assets); custom headers are not available on Pages — stated honestly,
not faked with a `_headers` file Pages would ignore. Mitigations:
small total payload (~80 KB gzip first load), single JS/CSS file (no
request waterfall), hero WebP primary (GIF fallback only).
If a custom domain + Cloudflare is added later (owner decision):
HTML `max-age=600`, assets `max-age=86400, stale-while-revalidate=604800`,
gzip/brotli on text — the local load-test server already sends exactly
these headers so behaviour is pre-verified.

## Load evidence
`node scripts/load-test.mjs 500` — local static server, 50 concurrent,
gzip on text, 0 errors required (see STATE for measured run).
Pages/Fastly edge capacity is GitHub's; our job is keeping every
response cacheable and small, which the budgets above enforce.
