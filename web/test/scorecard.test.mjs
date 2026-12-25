import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const app = readFileSync(join(web, "app.js"), "utf8");
const html = readFileSync(join(web, "index.html"), "utf8");

const SECRET = "sk-ant-" + "A".repeat(32);

function fakeDom({ webm = true } = {}) {
  const byId = {};
  const drawnText = [];
  function makeCtx(canvas) {
    const ctx = { canvas };
    for (const m of ["fillRect", "beginPath", "moveTo", "lineTo", "stroke",
      "fill", "arc", "rect", "roundRect", "setTransform", "save", "scale",
      "restore"]) ctx[m] = () => {};
    ctx.fillText = (t) => { drawnText.push(String(t)); };
    ctx.measureText = (t) => ({ width: String(t).length * 10 });
    ctx.getImageData = (x, y, w, h) => {
      const data = new Uint8ClampedArray(w * h * 4);
      for (let i = 0; i < w * h; i++) {
        data[i * 4] = (i % 251);
        data[i * 4 + 1] = (i * 7) % 251;
        data[i * 4 + 2] = 200;
        data[i * 4 + 3] = 255;
      }
      return { data, width: w, height: h };
    };
    return ctx;
  }
  function make(tag) {
    const n = {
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
      getContext() { return makeCtx(this); },
      set textContent(v) { this._text = v; if (v === "") this.children = []; },
      get textContent() {
        return this._text + this.children.map((c) => c.textContent).join(" ");
      },
    };
    if (tag === "canvas") {
      n.toBlob = (cb, type) => cb(new Blob(["PNGDATA"], { type }));
      if (webm) n.captureStream = () => ({ fake: true });
    }
    return n;
  }
  for (const id of ["input", "filename", "results", "truncation", "scan",
    "sample", "clear", "repo", "load-repo", "copy-share", "loader-status",
    "drop", "files", "archetype-tabs", "archetype-panel",
    "viz", "viz-play", "viz-restart", "viz-scrub", "viz-speed",
    "viz-time", "viz-fps", "viz-inspector",
    "gauntlet-start", "gauntlet-untimed", "gauntlet-timer",
    "gauntlet-progress", "gauntlet-panel",
    "patch-toggle", "patch-panel", "patch-source",
    "scorecard-canvas", "scorecard-png", "scorecard-webm",
    "scorecard-gif", "scorecard-copy", "scorecard-source",
    "scorecard-status"]) byId[id] = make(id.endsWith("canvas") || id === "viz"
      ? "canvas" : "div");
  byId.truncation.hidden = true;
  byId["loader-status"].hidden = true;
  byId["patch-panel"].hidden = true;
  byId["scorecard-canvas"].width = 1200;
  byId["scorecard-canvas"].height = 630;
  const body = make("body");
  const document = {
    body,
    getElementById: (id) => byId[id],
    createElement: (tag) => make(tag),
    createTextNode: (t) => { const n = make("#text"); n._text = t; return n; },
    addEventListener() {},
  };
  return { byId, document, body, drawnText };
}

function runApp({ search = "", webm = true } = {}) {
  const { byId, document, body, drawnText } = fakeDom({ webm });
  const intervals = [];
  const copied = [];
  const downloads = [];
  const rafQueue = [];
  let fetchCalls = 0;
  const clock = { now: 1000000 };
  class FakeRecorder {
    static isTypeSupported(m) { return m.startsWith("video/webm"); }
    constructor(stream, opts) { this.mimeType = opts.mimeType; }
    start() { this.started = true; }
    stop() {
      if (this.ondataavailable)
        this.ondataavailable({ data: new Blob(["WEBMDATA"]) });
      if (this.onstop) this.onstop();
    }
  }
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder, Uint8Array, Map,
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
    requestAnimationFrame: (fn) => { rafQueue.push(fn); return rafQueue.length; },
    fetch: () => { fetchCalls++; return Promise.reject(new Error("no fetch")); },
    ...(webm ? { MediaRecorder: FakeRecorder } : {}),
  });
  vm.runInContext(app, ctx);
  return { byId, body, intervals, clock, copied, downloads, drawnText,
    rafQueue, api: ctx.__agentKillcam, fetchCalls: () => fetchCalls };
}

function flushRaf(rafQueue, startTs = 0, step = 900) {
  let ts = startTs;
  let guard = 0;
  while (rafQueue.length && guard++ < 50) {
    const fn = rafQueue.shift();
    fn(ts);
    ts += step;
  }
}

test("html: 1200x630 canvas, export buttons, watermark/lock copy", () => {
  assert.match(html, /id="scorecard-canvas" width="1200" height="630"/);
  for (const id of ["scorecard-png", "scorecard-webm", "scorecard-gif",
    "scorecard-copy", "scorecard-status"])
    assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /1200×630 canvas scorecard/);
  assert.match(html, /exact denominators/);
  assert.match(html, /exports lock while a gauntlet round is active/);
  assert.match(html, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
});

test("default archetype: honest counts, approval, denominators drawn", () => {
  const { byId, api, drawnText, fetchCalls } = runApp();
  const data = api.scorecardData();
  assert.equal(data.classification, "approval-unknown");
  assert.match(data.tierText, /TRIFECTA-CAPABLE — approval unknown/);
  assert.equal(data.counts.capable, 1);
  assert.match(data.approval, /approval-unknown/);
  assert.match(data.approval, /not zero-click/);
  assert.equal(data.vulnerableBytes, 47);
  assert.equal(data.fixedBytes, 0);
  assert.equal(data.fixedBlocked, true);
  assert.equal(data.benignBytes, 14);
  assert.equal(data.benignStatus, 200);
  assert.ok(data.unresolved > 0 || data.manualActions > 0,
    "placeholder stays unresolved");
  const drawn = drawnText.join("\n");
  assert.match(drawn, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
  assert.match(drawn, /Tier 1 0\/3,478 classified \(\+7 quarantined unverified\)/);
  assert.match(drawn, /Tier 0 11\/3,485 \(8\/11 curl\)/);
  assert.match(drawn, /Tier 2 205\/3,485/);
  assert.match(drawn, /approval-unknown 10\/3,485/);
  assert.match(drawn, /popular-repo-biased sample, exact denominators/);
  assert.match(drawn, /NOT clean/);
  assert.match(byId["scorecard-canvas"].attrs["aria-label"],
    /SYNTHETIC HONEYPOT REPLAY/);
  assert.equal(fetchCalls(), 0);
});

test("PNG export downloads watermarked blob, sanitized filename", async () => {
  const { byId, api, downloads, fetchCalls } = runApp();
  assert.equal(await api.exportScorecardPng(), true);
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].type, "image/png");
  assert.equal(await downloads[0].text(), "PNGDATA");
  const a = byId && downloads; // filename checked via helper below
  assert.ok(a);
  assert.match(api.scorecardFilename(api.scorecardData(), "png"),
    /^agent-killcam-scorecard-[a-z0-9-]+\.png$/);
  assert.equal(fetchCalls(), 0);
});

test("hostile label: filename + formula-safe text, secret scrubbed", async () => {
  const { byId, api, copied, drawnText } = runApp();
  byId.input.value = JSON.stringify({ mcpServers: {
    vault: { command: "npx", args: ["-y", "vault-mcp"],
      env: { VAULT_API_KEY: SECRET } },
  } });
  byId.filename.value = ".mcp.json";
  byId.scan.click();
  const data = api.scorecardData();
  const text = api.scorecardText(data);
  assert.ok(!text.includes(SECRET), "secret in scorecard text");
  assert.ok(!drawnText.join("\n").includes(SECRET), "secret drawn");
  assert.match(text, /unresolved placeholder pins: [1-9]/);
  // Filename: traversal/formula/shell chars cannot survive.
  for (const hostile of ["../../etc/passwd", "=cmd|' /C calc'!A0",
    "+2+2", "-rf ~", "@SUM(A1:A9)", "x.png; rm -rf ~ $(id)"]) {
    const name = api.scorecardFilename({ label: hostile }, "png");
    assert.match(name, /^agent-killcam-scorecard-[a-z0-9-]*\.png$/, name);
    assert.ok(!/[=+\-@;`$()/\\]/.test(name.replace(/^agent-killcam-scorecard-/, "")
      .replace(/\.png$/, "").replace(/-/g, "")), name);
  }
  assert.equal(api.scorecardFilename({ label: "=evil" }, "exe"),
    "agent-killcam-scorecard-evil.png");
  // Copy button: watermarked, formula-safe, secret-free.
  byId["scorecard-copy"].click();
  await Promise.resolve();
  assert.match(copied[0], /SYNTHETIC HONEYPOT REPLAY/);
  assert.ok(!copied[0].includes(SECRET));
  for (const line of copied[0].split("\n"))
    assert.ok(!/^[=+\-@]/.test(line), line);
});

test("GIF encoder: valid GIF89a, loop, frames; export downloads it", async () => {
  const { api, downloads, fetchCalls } = runApp();
  const frame = (v) => {
    const rgba = new Uint8ClampedArray(8 * 4 * 4);
    for (let i = 0; i < 8 * 4; i++) {
      rgba[i * 4] = v; rgba[i * 4 + 1] = 128; rgba[i * 4 + 2] = 255;
      rgba[i * 4 + 3] = 255;
    }
    return { width: 8, height: 4, rgba };
  };
  const bytes = api.gifEncodeFrames([frame(0), frame(255)], 12);
  assert.equal(String.fromCharCode(...bytes.slice(0, 6)), "GIF89a");
  assert.equal(bytes[6] | (bytes[7] << 8), 8);
  assert.equal(bytes[8] | (bytes[9] << 8), 4);
  assert.ok(Buffer.from(bytes).includes("NETSCAPE2.0"));
  assert.equal(bytes[bytes.length - 1], 0x3B);
  // Larger noisy frame exercises LZW dictionary growth/reset paths.
  const big = { width: 200, height: 120,
    rgba: new Uint8ClampedArray(200 * 120 * 4) };
  let seed = 42;
  for (let i = 0; i < big.rgba.length; i++) {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    big.rgba[i] = seed & 255;
  }
  const bigBytes = api.gifEncodeFrames([big], 12);
  assert.equal(String.fromCharCode(...bigBytes.slice(0, 6)), "GIF89a");
  assert.equal(bigBytes[bigBytes.length - 1], 0x3B);

  assert.equal(await api.exportScorecardGif(), true);
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].type, "image/gif");
  const head = new Uint8Array(await downloads[0].arrayBuffer());
  assert.equal(String.fromCharCode(...head.slice(0, 6)), "GIF89a");
  assert.equal(head[6] | (head[7] << 8), 600);
  assert.equal(head[8] | (head[9] << 8), 315);
  assert.equal(fetchCalls(), 0);
});

test("WebM export via MediaRecorder; honest fallback when unsupported", async () => {
  const ok = runApp();
  const pending = ok.api.exportScorecardWebm();
  flushRaf(ok.rafQueue, 0, 900);
  assert.equal(await pending, true);
  assert.equal(ok.downloads.length, 1);
  assert.equal(ok.downloads[0].type, "video/webm");
  assert.equal(await ok.downloads[0].text(), "WEBMDATA");
  assert.match(ok.byId["scorecard-status"].textContent, /animated WebM/);
  assert.equal(ok.fetchCalls(), 0);

  const no = runApp({ webm: false });
  assert.equal(await no.api.exportScorecardWebm(), false);
  assert.equal(no.downloads.length, 0);
  assert.match(no.byId["scorecard-status"].textContent,
    /not supported in this browser/);
  assert.match(no.byId["scorecard-status"].textContent, /GIF or PNG/);
});

test("gauntlet locks scorecard (buttons + canvas + exports), unlocks after", async () => {
  const { byId, api, intervals, clock, downloads, drawnText } = runApp();
  api.startGauntlet({ untimed: false });
  assert.equal(api.scorecardState().locked, true);
  for (const id of ["scorecard-png", "scorecard-webm", "scorecard-gif",
    "scorecard-copy"]) assert.equal(byId[id].disabled, true, id);
  assert.match(byId["scorecard-source"].textContent, /locked during gauntlet/);
  assert.match(drawnText.join("\n"), /Scorecard locked during gauntlet/);
  assert.equal(await api.exportScorecardPng(), false);
  assert.equal(await api.exportScorecardGif(), false);
  assert.equal(await api.exportScorecardWebm(), false);
  assert.equal(downloads.length, 0);
  clock.now += 60000;
  intervals[intervals.length - 1].fn();
  assert.equal(api.gauntletState().active, false);
  assert.equal(api.scorecardState().locked, false);
  assert.equal(byId["scorecard-png"].disabled, false);
  assert.equal(await api.exportScorecardPng(), true);
  assert.equal(downloads.length, 1);
});

test("deep links: ?score=1 ready; ?g=1&score=1 stays locked", () => {
  const a = runApp({ search: "?score=1" });
  assert.equal(a.api.scorecardState().locked, false);
  assert.match(a.byId["scorecard-status"].textContent, /Scorecard ready/);
  assert.equal(a.fetchCalls(), 0);
  const b = runApp({ search: "?g=1&score=1" });
  assert.equal(b.api.gauntletState().active, true);
  assert.equal(b.api.scorecardState().locked, true);
  assert.equal(b.byId["scorecard-png"].disabled, true);
  assert.equal(b.fetchCalls(), 0);
});
