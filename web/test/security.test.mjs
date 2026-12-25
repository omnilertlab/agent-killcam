/* Phase 25: hostile-input XSS + zero-telemetry, static half.
   The live half is web/security-audit.mjs (headless Chrome CDP:
   payload execution canary, DOM sink census, network log, storage).
   These tests pin the invariants that make the live result structural:
   no HTML-parsing sinks, no code-eval sinks, no storage/telemetry
   APIs, exactly one fetch call site, Trusted Types enforced. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const html = readFileSync(join(web, "index.html"), "utf8");
const css = readFileSync(join(web, "style.css"), "utf8");
const app = readFileSync(join(web, "app.js"), "utf8");
const src = readFileSync(join(web, "src/app.src.js"), "utf8");

test("CSP: Trusted Types enforced, every fetch directive locked down", () => {
  const csp = html.match(/Content-Security-Policy" content="([^"]+)"/)[1];
  for (const d of [
    "default-src 'none'", "script-src 'self'", "style-src 'self'",
    "object-src 'none'", "frame-src 'none'", "worker-src 'none'",
    "manifest-src 'none'", "base-uri 'none'", "form-action 'none'",
    "connect-src https://raw.githubusercontent.com https://api.github.com",
    "require-trusted-types-for 'script'", "trusted-types 'none'",
  ]) assert.ok(csp.includes(d), d);
  assert.ok(!/unsafe-inline|unsafe-eval|unsafe-hashes|'strict-dynamic'/.test(csp),
    "no unsafe-* escape hatch");
  assert.ok(!/\*/.test(csp), "no wildcard source anywhere in CSP");
  /* img-src is the only data: allowance (scorecard PNG data URL). */
  assert.ok(!/(script|style|connect|font|media)-src[^;]*\bdata:/.test(csp));
  assert.match(html, /<meta name="referrer" content="no-referrer">/);
});

test("no HTML-parsing or code-eval sinks in src or bundle", () => {
  const sinks = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|createElementNS|Range\(\)|createContextualFragment|\beval\s*\(|new Function|setTimeout\s*\(\s*["'`]|setInterval\s*\(\s*["'`]/;
  assert.ok(!sinks.test(src), "sink in app.src.js");
  assert.ok(!sinks.test(app), "sink in bundled app.js");
  /* No inline event handlers or javascript: URLs in the static page. */
  assert.ok(!/\son\w+\s*=/i.test(html), "inline handler in index.html");
  assert.ok(!/javascript:/i.test(html + css), "javascript: URL in page/css");
  /* setAttribute is only ever called with a literal allowlisted name,
     never a payload-controlled attribute name (href/src/on*). */
  const names = [...src.matchAll(/setAttribute\(\s*"([^"]+)"/g)].map((m) => m[1]);
  assert.ok(names.length > 0);
  for (const n of names) {
    assert.ok(["aria-label", "aria-selected", "aria-labelledby", "aria-controls",
      "aria-expanded", "aria-disabled", "aria-live", "tabindex", "role", "id",
      "data-slug"].includes(n), `setAttribute name not allowlisted: ${n}`);
  }
  assert.ok(!/setAttribute\(\s*(?!")/.test(src),
    "setAttribute with non-literal name");
  /* href assignment only for locally-created blob/data download URLs. */
  for (const m of src.matchAll(/\.href\s*=\s*([^\n;]+)/g)) {
    assert.match(m[1], /^(url|canvas\.toDataURL)/,
      `href assigned from non-local source: ${m[1]}`);
  }
});

test("zero telemetry: no storage, cookies, beacons, or third-party hosts", () => {
  const banned = /localStorage|sessionStorage|document\.cookie|indexedDB|sendBeacon|WebSocket|EventSource|XMLHttpRequest|serviceWorker|Notification\.|geolocation|analytics|gtag|plausible|posthog|mixpanel|segment\.io|sentry\.io/i;
  assert.ok(!banned.test(src), "telemetry/storage API in app.src.js");
  assert.ok(!banned.test(app), "telemetry/storage API in bundled app.js");
  assert.ok(!banned.test(html + css), "telemetry in page/css");
  /* Exactly one fetch call site: the capped repo-loader wrapper. */
  const fetches = [...src.matchAll(/\bfetch\s*\(/g)];
  assert.equal(fetches.length, 1, "fetch call sites in app.src.js");
  assert.match(src, /credentials: "omit"/);
  assert.match(src, /referrerPolicy: "no-referrer"/);
  assert.match(src, /cache: "no-store"/);
  /* Every https host literal is a GitHub loader host or a synthetic
     .invalid fixture host that CSP/connect-src can never reach. */
  for (const m of src.matchAll(/https:\/\/([a-z0-9.-]+)/gi)) {
    assert.ok(["raw.githubusercontent.com", "api.github.com"].includes(m[1]) ||
      m[1].endsWith(".invalid"), `unexpected host: ${m[1]}`);
  }
  assert.ok(!/@import|url\(\s*['"]?https?:/i.test(css), "remote CSS");
  assert.ok(!/src\s*=\s*"https?:/i.test(html), "remote asset in html");
  const hrefs=[...html.matchAll(/href\s*=\s*"(https?:[^"]*)"/gi)].map(m=>m[1]);
  assert.deepEqual(hrefs,["https://omnilertlab.github.io/agent-killcam/"],"only canonical href remote");
});
