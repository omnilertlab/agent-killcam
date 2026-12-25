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
      width: 960, height: 420, clientWidth: 375, checked: false,
      appendChild(c) { this.children.push(c); return c; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k] ?? null; },
      focus() { this.focused = true; }, select() { this.selected = true; },
      remove() { this.removed = true; },
      click() { if (this.listeners.click) this.listeners.click(); },
      getBoundingClientRect() { return { left: 0, width: 375 }; },
      getContext() {
        const ctx = {};
        for (const m of ["fillRect", "beginPath", "moveTo", "lineTo", "stroke",
          "fill", "arc", "rect", "roundRect", "setTransform", "fillText"])
          ctx[m] = () => {};
        ctx.measureText = (t) => ({ width: String(t).length * 8 });
        return ctx;
      },
      set textContent(v) { this._text = v; if (v === "") this.children = []; },
      get textContent() {
        return this._text + this.children.map((c) => c.textContent).join(" ");
      },
    };
  }
  for (const id of ["input", "filename", "results", "truncation", "scan",
    "sample", "clear", "repo", "load-repo", "copy-share", "loader-status",
    "drop", "files", "archetype-tabs", "archetype-panel",
    "viz", "viz-play", "viz-restart", "viz-scrub", "viz-speed",
    "viz-time", "viz-fps", "viz-inspector",
    "gauntlet-start", "gauntlet-untimed", "gauntlet-timer",
    "gauntlet-progress", "gauntlet-panel",
    "patch-toggle", "patch-panel", "patch-source"]) byId[id] = make("div");
  byId.truncation.hidden = true;
  byId["loader-status"].hidden = true;
  byId["patch-panel"].hidden = true;
  const body = make("body");
  const document = {
    body,
    getElementById: (id) => byId[id],
    createElement: (tag) => make(tag),
    createTextNode: (t) => { const n = make("#text"); n._text = t; return n; },
    addEventListener() {},
  };
  return { byId, document, body };
}

function runApp({ search = "" } = {}) {
  const { byId, document, body } = fakeDom();
  const intervals = [];
  const copied = [];
  const downloads = [];
  let fetchCalls = 0;
  const clock = { now: 1000000 };
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder,
    URL: {
      createObjectURL: (blob) => {
        downloads.push(blob);
        return "blob:fake-" + downloads.length;
      },
      revokeObjectURL() {},
    },
    Date: { now: () => clock.now },
    setInterval: (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; },
    clearInterval: () => {},
    location: { search, origin: "https://example.test", pathname: "/agent-killcam/" },
    history: { replaceState() {} },
    navigator: { clipboard: { writeText: (t) => { copied.push(t); return Promise.resolve(); } } },
    matchMedia: () => ({ matches: false }),
    requestAnimationFrame: () => 1,
    fetch: () => { fetchCalls++; return Promise.reject(new Error("no fetch")); },
  });
  vm.runInContext(app, ctx);
  return { byId, body, intervals, clock, copied, downloads,
    api: ctx.__agentKillcam, fetchCalls: () => fetchCalls };
}

function walk(n, out = []) {
  if (!n) return out;
  out.push(n);
  for (const c of n.children || []) walk(c, out);
  return out;
}

function buttonByText(root, text) {
  return walk(root).find((n) => n.tag === "button" &&
    n.textContent.trim() === text);
}

const SECRET = "sk-live-plantedsecretvalue1234567890";

test("html: drawer toggle aria + lock/watermark copy", () => {
  assert.match(html, /id="patch-toggle"[^>]*aria-expanded="false"/);
  assert.match(html, /aria-controls="patch-panel"/);
  assert.match(html, /id="patch-panel"[^>]*role="region"[^>]*hidden/);
  assert.match(html, /redacted\s+display-only diff/);
  assert.match(html, /locks while a gauntlet round is active/);
  assert.match(html, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
});

test("default archetype: one click opens diff/manual/commands, zero fetch", async () => {
  const { byId, api, copied, downloads, fetchCalls } = runApp();
  assert.equal(byId["patch-panel"].hidden, true);
  byId["patch-toggle"].click();
  assert.equal(byId["patch-panel"].hidden, false);
  assert.equal(byId["patch-toggle"].attrs["aria-expanded"], "true");
  const text = byId["patch-panel"].textContent;
  assert.match(text, /display-only \(do not apply\)/);
  assert.match(text, /Manual actions — unresolved placeholders are NOT clean/);
  assert.match(text, /npx agent-killcam scan \.mcp\.json --fix --write/);
  assert.match(text, /SYNTHETIC HONEYPOT REPLAY/);
  const art = api.patchArtifacts();
  assert.ok(art.fix.diff.length > 0);
  assert.equal(art.fix.diffDisplayOnly, true);
  assert.ok(art.manualActions.length > 0);
  assert.ok(art.downloads.length >= 1);

  buttonByText(byId["patch-panel"], "Copy patch").click();
  await Promise.resolve();
  assert.match(copied[0], /redacted display diff, do not apply/);
  assert.ok(copied[0].includes(art.fix.diff));

  buttonByText(byId["patch-panel"], "Copy CLI commands").click();
  await Promise.resolve();
  assert.match(copied[1], /npx agent-killcam scan \.mcp\.json\n/);
  assert.match(copied[1], /--replay/);

  const dl = walk(byId["patch-panel"]).find((n) => n.tag === "button" &&
    n.textContent.startsWith("Download hardened-"));
  dl.click();
  assert.equal(downloads.length, 1);
  const bodyText = await downloads[0].text();
  assert.equal(bodyText, art.downloads[0].text);
  assert.equal(fetchCalls(), 0);
});

test("paste scan: secret env becomes ${VAR} in download, never echoed", async () => {
  const { byId, api, fetchCalls } = runApp();
  byId.input.value = JSON.stringify({ mcpServers: {
    vault: { command: "npx", args: ["-y", "vault-mcp"],
      env: { VAULT_API_KEY: SECRET } },
  } });
  byId.filename.value = ".mcp.json";
  byId.scan.click();
  assert.equal(api.patchState().label, "your scan");
  byId["patch-toggle"].click();
  const text = byId["patch-panel"].textContent;
  assert.ok(!text.includes(SECRET), "secret in panel");
  assert.match(text, /unresolved_placeholder_pin|Manual actions/);
  const art = api.patchArtifacts();
  assert.ok(!art.copyText.includes(SECRET), "secret in copied patch");
  assert.ok(!art.commands.includes(SECRET));
  assert.equal(art.downloads.length, 1);
  assert.ok(art.downloads[0].text.includes("${VAULT_API_KEY}"),
    art.downloads[0].text);
  assert.ok(!art.downloads[0].text.includes(SECRET), "secret in download");
  // Placeholder pin stays honestly unresolved, not silently clean.
  assert.ok(art.unresolved.length > 0 || art.manualActions.length > 0);
  assert.equal(fetchCalls(), 0);
});

test("hostile filename cannot inject into copied CLI commands", () => {
  const { byId, api } = runApp();
  byId.input.value = JSON.stringify({ mcpServers: {
    web: { command: "npx", args: ["-y", "fetch-mcp"] },
  } });
  byId.filename.value = "x.json; rm -rf ~ $(id)";
  byId.scan.click();
  const art = api.patchArtifacts();
  assert.equal(art.file, "mcp.json");
  assert.ok(!/[;`$()]/.test(art.commands), art.commands);
  assert.ok(!art.commands.includes("rm -rf"));
});

test("gauntlet locks drawer (closes + empties), timeout unlocks", () => {
  const { byId, api, intervals, clock } = runApp();
  byId["patch-toggle"].click();
  assert.equal(api.patchState().open, true);
  api.startGauntlet({ untimed: false });
  assert.equal(api.patchState().locked, true);
  assert.equal(api.patchState().open, false);
  assert.equal(byId["patch-panel"].hidden, true);
  assert.equal(byId["patch-panel"].textContent.trim(), "");
  assert.equal(byId["patch-toggle"].disabled, true);
  assert.match(byId["patch-toggle"].textContent, /locked during gauntlet/);
  assert.equal(api.setPatchOpen(true), false);
  assert.equal(byId["patch-panel"].hidden, true);
  clock.now += 60000;
  intervals[intervals.length - 1].fn();
  assert.equal(api.gauntletState().active, false);
  assert.equal(api.patchState().locked, false);
  assert.equal(byId["patch-toggle"].disabled, false);
  byId["patch-toggle"].click();
  assert.equal(byId["patch-panel"].hidden, false);
});

test("clean archetype: no diff invented, download still offered", () => {
  const { byId, api } = runApp();
  api.selectArchetype("12-clean-hardened");
  byId["patch-toggle"].click();
  const text = byId["patch-panel"].textContent;
  assert.match(text, /\(no changes needed\)/);
  const art = api.patchArtifacts();
  assert.equal(art.fix.diff, "");
  assert.ok(art.downloads.length >= 1);
});

test("keyboard: Escape closes drawer and refocuses toggle", () => {
  const { byId, api } = runApp();
  byId["patch-toggle"].click();
  assert.equal(api.patchState().open, true);
  byId["patch-panel"].listeners.keydown({ key: "Escape" });
  assert.equal(api.patchState().open, false);
  assert.equal(byId["patch-panel"].hidden, true);
  assert.equal(byId["patch-toggle"].attrs["aria-expanded"], "false");
  assert.equal(byId["patch-toggle"].focused, true);
});

test("deep links: ?patch=1 opens; ?g=1&patch=1 stays locked shut", () => {
  const a = runApp({ search: "?patch=1" });
  assert.equal(a.api.patchState().open, true);
  assert.equal(a.byId["patch-panel"].hidden, false);
  assert.equal(a.fetchCalls(), 0);
  const b = runApp({ search: "?g=1&patch=1" });
  assert.equal(b.api.gauntletState().active, true);
  assert.equal(b.api.patchState().locked, true);
  assert.equal(b.api.patchState().open, false);
  assert.equal(b.byId["patch-panel"].hidden, true);
  assert.equal(b.fetchCalls(), 0);
});
