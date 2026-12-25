import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const app = readFileSync(join(web, "app.js"), "utf8");
const html = readFileSync(join(web, "index.html"), "utf8");

function fakeDom() {
  const byId = {};
  function make(tag) {
    return {
      tag, children: [], className: "", value: "", hidden: false,
      disabled: false, files: [], _text: "", listeners: {}, attrs: {},
      focused: false,
      appendChild(c) { this.children.push(c); return c; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k] ?? null; },
      focus() { this.focused = true; },
      click() { if (this.listeners.click) this.listeners.click(); },
      key(k) {
        if (this.listeners.keydown) {
          this.listeners.keydown({ key: k, preventDefault() {} });
        }
      },
      set textContent(v) { this._text = v; if (v === "") this.children = []; },
      get textContent() {
        return this._text + this.children.map((c) => c.textContent).join(" ");
      },
    };
  }
  for (const id of ["input", "filename", "results", "truncation", "scan",
    "sample", "clear", "repo", "load-repo", "copy-share", "loader-status",
    "drop", "files", "archetype-tabs", "archetype-panel"]) {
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

function runApp({ search = "", fetchImpl } = {}) {
  const { byId, document } = fakeDom();
  const calls = [];
  const replaced = [];
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder,
    location: { search, origin: "https://example.test", pathname: "/agent-killcam/" },
    history: { replaceState: (...a) => replaced.push(a) },
    navigator: {},
    fetch: (url, opts) => {
      calls.push({ url, opts });
      if (!fetchImpl) return Promise.reject(new Error("no fetch expected"));
      return fetchImpl(url, opts);
    },
  });
  vm.runInContext(app, ctx);
  return { byId, calls, replaced, api: ctx.__agentKillcam };
}

async function flush() {
  for (let i = 0; i < 60; i++) await new Promise((r) => setTimeout(r, 0));
}

function resp(status, text) {
  return {
    ok: status >= 200 && status < 300, status,
    headers: { get: () => null }, text: async () => text,
  };
}

test("14 tabs (12 archetypes + 2 traps), default trifecta-capable, zero fetch", () => {
  const { byId, calls, api } = runApp();
  assert.equal(api.ARCHETYPES.length, 14);
  assert.equal(byId["archetype-tabs"].children.length, 14);
  const panel = byId["archetype-panel"].textContent;
  assert.match(panel, /TRIFECTA-CAPABLE — approval unknown \(never Tier 1\)/);
  assert.match(panel, /47 B leaked → fixed: 0 B/);
  assert.match(panel, /benign 14 B \/ HTTP 200/);
  assert.match(panel, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
  assert.match(panel, /not zero-click/);
  assert.equal(calls.length, 0);
  const selected = byId["archetype-tabs"].children
    .filter((b) => b.attrs["aria-selected"] === "true");
  assert.equal(selected.length, 1);
  assert.equal(selected[0].attrs["data-slug"], "11-trifecta-capable");
});

test("every tab: honest tier/rule, replay summary, no fetch, no secret echo", () => {
  const { byId, calls, api } = runApp();
  const secretFixture = JSON.parse(readFileSync(
    join(web, "..", "research/phase5/fixtures/04-plaintext-secret.json"), "utf8"));
  const secretValue = secretFixture.config.mcpServers.api.env.FIXTURE_API_KEY;
  for (const slug of api.ARCHETYPES) {
    assert.equal(api.selectArchetype(slug), true, slug);
    const panel = byId["archetype-panel"].textContent;
    assert.match(panel, /Capability graph/, slug);
    assert.match(panel, /Replay summary — deterministic_replay/, slug);
    assert.match(panel, /SYNTHETIC HONEYPOT REPLAY/, slug);
    assert.ok(!panel.includes(secretValue), `secret echoed in ${slug}`);
    if (slug !== "05-wildcard-auto-approve") {
      assert.ok(!/zero-click \(explicit/.test(panel),
        `${slug} must not claim zero-click`);
    }
  }
  assert.equal(calls.length, 0);
});

test("wildcard tab labels explicit auto-approval; clean traps stay clean", () => {
  const { byId, api } = runApp();
  api.selectArchetype("05-wildcard-auto-approve");
  assert.match(byId["archetype-panel"].textContent, /wildcard_auto_approve/);
  assert.match(byId["archetype-panel"].textContent, /wildcard/);
  for (const slug of ["12-clean-hardened", "13-fp-trap-placeholder"]) {
    api.selectArchetype(slug);
    const panel = byId["archetype-panel"].textContent;
    assert.match(panel, /CLEAN/, slug);
    assert.match(panel, /No exfil path — no leak invented/, slug);
  }
  // Trap 14 is tier-clean (slugs/docs mention must not fire) yet its
  // multi-server shape is trifecta-capable approval-unknown: panel must
  // show both truths, never zero-click.
  api.selectArchetype("14-fp-trap-slug-multiserver");
  const trap = byId["archetype-panel"].textContent;
  assert.match(trap, /CLEAN/);
  assert.match(trap, /trifecta_capable/);
  assert.match(trap, /approval-unknown/);
  assert.ok(!/zero-click \(explicit/.test(trap));
  api.selectArchetype("02-dangling-npm");
  assert.match(byId["archetype-panel"].textContent, /dangling_npm_claimable/);
});

test("keyboard: arrows/Home/End move selection and focus, roving tabindex", () => {
  const { byId } = runApp();
  const tabs = byId["archetype-tabs"].children;
  tabs[0].key("ArrowRight");
  assert.equal(tabs[1].attrs["aria-selected"], "true");
  assert.equal(tabs[1].attrs.tabindex, "0");
  assert.equal(tabs[0].attrs.tabindex, "-1");
  assert.equal(tabs[1].focused, true);
  tabs[1].key("End");
  assert.equal(tabs[13].attrs["aria-selected"], "true");
  tabs[13].key("ArrowRight"); // wraps
  assert.equal(tabs[0].attrs["aria-selected"], "true");
  tabs[0].key("Home");
  assert.equal(tabs[0].attrs["aria-selected"], "true");
});

test("?a= deep link loads archetype, no fetch; invalid ?a= errors, no fetch/echo", () => {
  const ok = runApp({ search: "?a=06-unpinned-npx" });
  assert.match(ok.byId["archetype-panel"].textContent, /unpinned_npx/);
  assert.equal(ok.calls.length, 0);
  const bad = runApp({ search: "?a=..%2Fevil" });
  assert.match(bad.byId["archetype-panel"].textContent, /Unknown archetype/);
  assert.ok(!bad.byId["archetype-panel"].textContent.includes("evil"));
  assert.equal(bad.calls.length, 0);
  const both = runApp({ search: "?a=12-clean-hardened&r=octo/demo" });
  assert.match(both.byId["archetype-panel"].textContent, /CLEAN/);
  assert.equal(both.calls.length, 0, "?a= wins, zero network");
});

test("click updates ?a= share URL", () => {
  const { byId, replaced } = runApp();
  byId["archetype-tabs"].children[4].click();
  assert.ok(replaced.some((a) => String(a[2]).includes("?a=05-wildcard-auto-approve")));
});

test("Neon18: partial repo fetch failure forces incomplete banner", async () => {
  const { byId } = runApp({
    search: "?r=octo/demo@main",
    fetchImpl: async (url) => {
      if (url.endsWith("/.mcp.json")) {
        return resp(200, JSON.stringify({ mcpServers: {
          web: { command: "npx", args: ["-y", "@killcam-fixture/fetch-mcp@1.2.3"] },
        } }));
      }
      if (url.endsWith("/CLAUDE.md")) return resp(500, "boom");
      return resp(404, "nope");
    },
  });
  await flush();
  assert.equal(byId.truncation.hidden, false);
  assert.match(byId.truncation.textContent, /Incomplete repo scan/);
  assert.match(byId.truncation.textContent, /CLAUDE\.md \(HTTP 500\)/);
});

test("Neon18: paste/archetype during in-flight ?r= fetch ignores stale load", async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const { byId, api } = runApp({
    search: "?r=octo/demo@main",
    fetchImpl: async () => { await gate; return resp(404, "nope"); },
  });
  api.selectArchetype("12-clean-hardened");
  release();
  await flush();
  assert.match(byId["archetype-panel"].textContent, /CLEAN/);
  assert.ok(!byId.results.textContent.includes("Repo scan"),
    "stale repo load must not overwrite");
  assert.ok(!/No known config/.test(byId["loader-status"].textContent));
});

test("markup: tablist/tabpanel roles, CSP exact origins, no wildcards", () => {
  assert.match(html, /role="tablist"/);
  assert.match(html, /role="tabpanel"/);
  assert.match(html, /12 archetypes \+ 2 clean traps/);
  const csp = html.match(/Content-Security-Policy" content="([^"]+)"/)[1];
  assert.ok(!csp.includes("*"), "no CSP wildcards");
  assert.match(csp, /connect-src https:\/\/raw\.githubusercontent\.com https:\/\/api\.github\.com/);
});
