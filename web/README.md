# agent-killcam web

Lean static scaffold: `index.html` + `style.css` + `app.js`, zero backend,
no fonts/analytics/telemetry. Total gzip is measured
by `build.mjs` and must stay under 120KB (Phase 19: ~50KB).

- `build.mjs` — deterministic zero-dependency bundler (no esbuild on the VM):
  wraps compiled core+parsers dist modules in IIFEs, appends `src/app.src.js`,
  writes `app.js`. Rebuild: `node web/build.mjs` from the repo root after
  `npm run build`.
- Strict CSP meta: `default-src 'none'`, self-only script/style,
  `connect-src https://raw.githubusercontent.com https://api.github.com`
  (exactly those two hosts; Phase 17's `connect-src 'none'` was relaxed
  only for the explicit repo loader). `frame-ancestors` needs a response
  header (meta ignores it) — set at hosting time.
- `?r=owner/repo[@ref]` loader (Phase 18): strict validation (no URLs,
  `..`, %-encoding, or extra segments — invalid values fetch nothing and
  are not echoed); fetches only the known paths `.mcp.json`, `mcp.json`,
  `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules` from
  raw.githubusercontent.com, plus api.github.com for the default branch
  when no `@ref` is given. No token/cookies (`credentials: omit`), 8s
  per-file timeout, 1MB per-file cap (streamed, cancelled over cap),
  visible per-file loading status, honest 404/rate-limit/too-large
  reporting — an empty or failed load is never presented as clean.
  Copy-share-link button builds the `?r=` URL.
- Paste + drag-and-drop/file-picker scan runs 100% client-side with zero
  network (test-asserted: fetch is never called without `?r=`/Load);
  untrusted text renders via `textContent` only. Oversize/capped input
  shows a visible incomplete-scan banner, never a silent clean.
- Archetype tabs (Phase 19): 12 synthetic archetypes + 2 clean traps
  (the 14 Phase 5 fixtures embedded), zero typing — click or arrow-key
  through tabs (roving tabindex, Home/End), deep-link `?a=<slug>`
  (invalid values fetch/echo nothing; `?a=` wins over `?r=`, zero
  network). Each tab runs scan + capability graph + deterministic
  replay summary locally; approval-unknown is never labelled zero-click
  (only explicit auto-approval evidence can earn it), clean traps show
  no invented leak, and the dangling archetype uses a synthetic
  in-page registry fixture (no real registry query). Paste/drop/tab
  selection invalidates any in-flight `?r=` load so stale results
  never overwrite; partial repo-fetch failure forces the incomplete
  banner, never clean.
- Dangling-package status stays `unknown` offline; the page never guesses.
- Copy carries the locked anti-hype numbers (Tier 1 0/3,478 classified +7 quarantined unverified, Tier 0 11,
  Tier 2 205, popular-repo-biased sample) and the synthetic-replay watermark.

Tests: `node --test web/test/web.test.mjs web/test/loader.test.mjs web/test/archetypes.test.mjs` (size,
CSP, no-external-beyond-GitHub, XSS, locked copy, fake-DOM bundle
execution, hostile paste, truncation, repo-param validation, mock-fetch
loader/404/rate-limit/oversize/secret, offline drop, share link).
Evidence: `evidence/desktop.png`, `evidence/mobile-375.png` (Phase 17),
`evidence/phase18-desktop.png` (invalid `?r=` error state),
`evidence/phase18-mobile-375.png`, `evidence/phase19-desktop.png`
(`?a=11-trifecta-capable`), `evidence/phase19-mobile-375.png`
(`?a=05-wildcard-auto-approve`) (headless Chromium, local server).
- Killcam visualizer (Phase 20): canvas PAGE→AGENT→TOOLS→GATE→SINK
  animation derived purely from the synthesized replay pair
  (`vizSceneAt(replay, t)` deterministic, unit-tested); play/pause/
  restart/scrub/speed (0.5×/1×/2×), keyboard space/arrows, click a node
  to inspect (secret-scrubbed via core `redactForDisplay`). Counter
  climbs in sync with the canary packet to 47 B, resets to 0 B at the
  fixed replay (47 B struck prior-run reference), stays 0 B through
  the blocked payload and benign 14 B/HTTP 200; a fix that does not
  break the path honestly shows the leak; no-path invents nothing.
  Ambient wire pulses + telemetry sweep keep every frame moving;
  watermark + `deterministic_replay` drawn on every frame.
  `prefers-reduced-motion` disables autoplay (scrub/play still work);
  pauses when the tab hides; new archetype/scan invalidates the old
  animation generation. `?viz=0.88` deep-links a paused frame.
  Headless bench (`?vizbench=1`): 600 frames in 304ms (~1974 fps
  capacity, Chromium headless); gzip total ~55.7KB (<120KB).
  Evidence: `evidence/phase20-desktop.png` (?viz=0.45, counter 40 B
  mid-chain), `evidence/phase20-mobile-375.png` (?viz=0.88, blocked
  0 B + benign 200).
- Red-Team Gauntlet (Phase 21): 45-second mini-CTF, 5 fixed synthetic
  rounds × 3 calls (tier / approval state / fix) = 15, keyboard-native
  radio options, immediate honest explanations, deterministic scoring
  (100/correct + 10/whole second left timed; untimed mode earns no
  bonus and is pre-ticked under `prefers-reduced-motion`), copyable
  share-score text, zero fetch/server. Rounds contrast approval-unknown
  trifecta-capable vs the same legs + explicit wildcards (the only
  zero-click round), wildcard-no-path Tier 2, curl-pipe-shell Tier 0,
  and a clean placeholder trap; ground truth is derived from core
  `analyze()` + `synthesizeReplay()` in tests, config display is
  secret-scrubbed line-by-line, watermark on every panel/share text.
  `?g=1` deep-links a started run. Gzip total ~61.4KB (<120KB).
  Evidence: `evidence/phase21-desktop.png`,
  `evidence/phase21-mobile-375.png` (round 1, timer running).
- Hardened patch & command drawer (Phase 22): one click for the selected
  archetype or last scan — redacted display-only unified diff (labelled
  do-not-apply), Copy patch, Download the separate applyable fixed file
  (`hardened-<name>`, secret env rewritten to `${VAR}` by the fix engine
  plus a `redactForDisplay` scrub), and copyable `npx agent-killcam
  scan/--fix/--fix --write/--replay` commands (filename shell-sanitised,
  hostile names fall back to `mcp.json`). Changes list carries provenance;
  unresolved placeholder pins/checksums/origins and manual actions are a
  prominent warning, never silently clean. Drawer locks shut (panel
  emptied, toggle disabled) while a gauntlet round is active so it cannot
  spoil fix calls; Escape closes and refocuses the toggle; `?patch=1`
  deep-links it open (gauntlet lock wins). Zero fetch. Gzip total
  ~64.2KB (<120KB). Evidence: `evidence/phase22-desktop.png`,
  `evidence/phase22-mobile-375.png` (`?patch=1`, drawer open).
- Canvas scorecard & exporter (Phase 23): 1200×630 scorecard canvas for
  the selected archetype or last scan — tier-count boxes (Tier 0/1/2,
  capable marker, quarantine), approval state (approval-unknown never
  zero-click; capable-clean sources badge TRIFECTA-CAPABLE, not CLEAN),
  replay vulnerable→fixed bytes with benign control, chain strip with
  packet/counter/prior-run-struck semantics, unresolved-placeholder /
  manual-action warning (never silently clean), and corpus counts with
  exact denominators (Tier 1 0/3,478 classified +7 quarantined unverified · Tier 0 11/3,485, 8/11
  curl-pipe-shell · Tier 2 205/3,485 · capable approval-unknown
  10/3,485, popular-repo-biased sample). Watermark top and bottom.
  Exports, all local with zero fetch: Download PNG (1200×630),
  Download WebM (canvas.captureStream + MediaRecorder vp9/vp8/webm,
  3.6s animated replay; honest fallback message naming GIF/PNG when
  unsupported), Download GIF (24 frames at 600×315 encoded locally by a
  small fixed 3-3-2-palette GIF89a/LZW encoder, loop forever — no
  dependency), and Copy scorecard text (formula-injection-safe: lines
  starting `= + - @` are apostrophe-prefixed). Every drawn/copied
  string is secret-scrubbed (`redactForDisplay` via `scrubVizText`);
  export filenames are scrubbed slugs
  (`agent-killcam-scorecard-<slug>.png|webm|gif`) so traversal, shell
  and formula characters cannot survive. Exports lock while a gauntlet
  round is active (buttons disabled, canvas replaced with a locked
  notice, export calls refused; `?g=1&score=1` stays locked), unlock on
  finish/timeout. `?score=1` deep-links a ready scorecard. Gzip total
  ~70.5KB (<120KB). Evidence: `evidence/phase23-desktop.png`,
  `evidence/phase23-mobile-375.png` (`?score=1`, buttons wrap clean).
- Mobile 375px & accessibility polish (Phase 24): no horizontal
  overflow at 320/375/768px (scorecard preview scales to viewport,
  canvas watermark/beat text fits via max-width), every interactive
  target ≥44px (buttons, archetype tabs, scrub slider, gauntlet
  options, untimed/file labels; 24px checkbox/radio inside 44px
  labels), visible 3px focus outline on everything focusable, skip
  link as first Tab stop, landmarks + sections labelled by their
  headings, one h1, every control labelled, drop zone is a labelled
  button-role target (Enter/Space opens the picker). Screen-reader
  announcements are small sr-only aria-live summaries (viz /
  archetype / gauntlet / scan / export status) — whole panels and
  per-frame inspector text are no longer live regions, and the visual
  gauntlet timer is aria-hidden. Canvas text alternatives: viz
  described-by summary + dynamic aria-label, scorecard aria-label is
  the full scorecard text. Contrast: muted text raised to #93a4bd
  (7.4:1 on panel; every text colour ≥4.5:1 on bg and panel, canvas
  included). Reduced motion: CSS animation/transition kill-switch,
  replay never autoplays and pauses live if the preference turns on,
  gauntlet pre-ticks Untimed, animated GIF/WebM exports warn that
  they are animated and point at the static PNG. WebM support is
  preflighted on load — browsers without MediaRecorder/captureStream
  WebM (notably iOS Safari) get the button disabled up front with a
  visible GIF/PNG note instead of a tap-and-fail; gauntlet unlock
  never re-enables it. Forced-colors (Windows HC) borders/focus
  included. Automated checks: `web/test/a11y.test.mjs` (9 tests in
  root `npm test`) plus `node web/a11y-audit.mjs` (headless Chrome
  CDP: overflow/targets/skip-link/gauntlet options/reduced-motion at
  320/375/768, screenshots `evidence/phase24-320.png`,
  `phase24-375.png`, `phase24-768.png`, visually inspected).
  Gzip total ~72.2KB (<120KB).
- Hostile-input XSS + zero-telemetry verification (Phase 25): CSP now
  also enforces Trusted Types (`require-trusted-types-for 'script';
  trusted-types 'none'`) plus explicit `object-src/frame-src/
  worker-src/manifest-src 'none'` — no policy is ever created, and
  the app has no HTML-parsing sink to feed (textContent only,
  setAttribute names allowlisted, href only blob/data downloads).
  `web/test/security.test.mjs` (3 tests in root `npm test`) pins
  CSP/sink/storage invariants statically; `node web/security-audit.mjs`
  drives headless Chrome over CDP against a localhost static server
  and fires script/img-onerror/svg/mXSS/javascript:/bidi/ANSI
  payloads through paste (JSON + markdown), drag-drop (hostile
  filename), URL params, and the repo loader (GitHub responses
  intercepted and fulfilled locally — no real egress), asserting the
  payload canary never executes, no payload-created DOM sinks,
  Trusted Types blocks innerHTML/inline-script/script-src/handler
  assignment, the network log is static-files-only except the
  explicit intercepted GitHub loader (api + 6 known raw paths), and
  cookie/local/session storage, IndexedDB and Cache Storage all
  stay empty. No analytics, beacons, websockets, or third-party
  hosts anywhere; the single fetch call site is the capped loader
  (`credentials: omit`, no-referrer, no-store).
