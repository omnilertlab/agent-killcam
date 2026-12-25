import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const html = readFileSync(join(web, "index.html"), "utf8");
const css = readFileSync(join(web, "style.css"), "utf8");
const app = readFileSync(join(web, "app.js"), "utf8");
const src = readFileSync(join(web, "src/app.src.js"), "utf8");

test("total gzip under 120KB budget", () => {
  const total = ["index.html", "style.css", "app.js"]
    .reduce((n, f) => n + gzipSync(readFileSync(join(web, f)), { level: 9 }).length, 0);
  assert.ok(total < 120 * 1024, `gzip total ${total}`);
});

test("strict CSP meta, no unsafe-inline/eval", () => {
  const m = html.match(/Content-Security-Policy" content="([^"]+)"/);
  assert.ok(m, "CSP meta present");
  for (const d of ["default-src 'none'", "script-src 'self'", "style-src 'self'",
    "connect-src https://raw.githubusercontent.com https://api.github.com",
    "base-uri 'none'", "form-action 'none'"]) {
    assert.ok(m[1].includes(d), d);
  }
  assert.ok(!/unsafe-inline|unsafe-eval/.test(m[1]));
  const connect = m[1].match(/connect-src ([^;]+)/)[1].trim().split(/\s+/);
  assert.deepEqual(connect,
    ["https://raw.githubusercontent.com", "https://api.github.com"],
    "connect-src is exactly the two GitHub hosts, nothing else");
});

test("no external requests beyond GitHub loader: no remote src/href, fonts, analytics, XHR/beacon", () => {
  assert.ok(!/src\s*=\s*"https?:/i.test(html), "remote asset in html");
  const hrefs=[...html.matchAll(/href\s*=\s*"(https?:[^"]*)"/gi)].map(m=>m[1]);
  assert.deepEqual(hrefs,["https://omnilertlab.github.io/agent-killcam/"],"only canonical href is remote");
  assert.ok(!/@import|url\(\s*['"]?https?:/i.test(css), "remote css");
  assert.ok(!/fonts\.|googleapis|analytics|gtag|plausible|posthog/i.test(html + css + src));
  assert.ok(!/XMLHttpRequest|sendBeacon|WebSocket|EventSource/.test(app),
    "non-fetch network API in bundle");
  const hosts = [...src.matchAll(/https:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1]);
  assert.ok(hosts.length > 0, "loader hosts present in src");
  for (const h of hosts) {
    assert.ok(["raw.githubusercontent.com", "api.github.com"].includes(h) ||
      h.endsWith(".invalid"), // synthetic fixture hosts, never fetched
      `unexpected host in app src: ${h}`);
  }
  assert.ok(!/<script(?![^>]*src="app\.js")/.test(html), "inline/extra script");
});

test("XSS: app renders untrusted text via textContent only", () => {
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(src));
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML/.test(app));
  assert.ok(src.includes("textContent"));
});

test("anti-hype locked numbers + watermark present", () => {
  for (const s of ["0 / 3,478", "11", "205", "167 unpinned", "10 wildcard",
    "popular-repo-biased", "SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY",
    "never counted as Tier 1", "7 quarantined unverified", "8 of the 11 are curl-pipe-shell"]) {
    assert.ok(html.includes(s), s);
  }
  assert.ok(!/\bcrisis\b|\bepidemic\b|PWNED|trifecta in the wild/i.test(html));
});

/* Minimal fake DOM to execute the real bundle end to end. */
function fakeDom() {
  const byId = {};
  function make(tag) {
    const n = {
      tag, children: [], className: "", value: "", hidden: false, _text: "",
      listeners: {},
      appendChild(c) { this.children.push(c); return c; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      set textContent(v) { this._text = v; if (v === "") this.children = []; },
      get textContent() {
        return this._text + this.children.map((c) => c.textContent).join(" ");
      },
    };
    return n;
  }
  for (const id of ["input", "filename", "results", "truncation", "scan", "sample", "clear",
    "repo", "load-repo", "copy-share", "loader-status", "drop", "files"]) {
    byId[id] = make("div");
  }
  byId.truncation.hidden = true;
  byId["loader-status"].hidden = true;
  const document = {
    getElementById: (id) => byId[id],
    createElement: (tag) => make(tag),
    createTextNode: (t) => { const n = make("#text"); n._text = t; return n; },
  };
  return { byId, document };
}

let fetchCalls = 0;
function runApp() {
  const { byId, document } = fakeDom();
  fetchCalls = 0;
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder,
    location: { search: "", origin: "https://example.test", pathname: "/agent-killcam/" },
    history: { replaceState() {} },
    navigator: {},
    fetch: () => { fetchCalls++; return Promise.reject(new Error("offline in test")); },
  });
  vm.runInContext(app, ctx);
  return byId;
}

test("bundle executes: synthetic sample scans, findings + graph rendered", () => {
  const byId = runApp();
  byId.sample.listeners.click();
  const out = byId.results.textContent;
  assert.match(out, /TIER 2/);
  assert.match(out, /trifecta_capable/);
  assert.match(out, /approval-unknown/);
  assert.ok(!/zero-click \(explicit/.test(out), "unknown upgraded to zero-click");
  assert.match(out, /unpinned_npx/);
  assert.match(out, /Capability graph/);
  assert.match(out, /SYNTHETIC HONEYPOT REPLAY/);
  assert.equal(byId.truncation.hidden, true);
  assert.equal(fetchCalls, 0, "paste/sample scan must stay offline (no ?r=)");
});

test("hostile paste: markup stays text, secret value never rendered", () => {
  const byId = runApp();
  byId.filename.value = ".mcp.json";
  byId.input.value = JSON.stringify({ mcpServers: {
    "<img src=x onerror=alert(1)>": { command: "npx", args: ["-y", "x-mcp@1.0.0"],
      env: { API_TOKEN: "sk-plantedsecretvalue1234567890" } },
  }});
  byId.scan.listeners.click();
  const out = byId.results.textContent;
  assert.ok(!out.includes("sk-plantedsecretvalue1234567890"), "secret leaked");
  assert.match(out, /plaintext_secret_env|token_pattern/);
});

test("oversize input: truncation banner visible, never silently clean", () => {
  const byId = runApp();
  byId.filename.value = "CLAUDE.md";
  byId.input.value = "# rules\n" + "x".repeat(1_100_000);
  byId.scan.listeners.click();
  assert.equal(byId.truncation.hidden, false);
  assert.match(byId.truncation.textContent, /Incomplete scan/);
});
