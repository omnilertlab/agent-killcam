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
  const drawn = [];
  function make(tag) {
    return {
      tag, children: [], className: "", value: "", hidden: false,
      disabled: false, files: [], _text: "", listeners: {}, attrs: {},
      width: 960, height: 420, clientWidth: 375,
      appendChild(c) { this.children.push(c); return c; },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      setAttribute(k, v) { this.attrs[k] = v; },
      getAttribute(k) { return this.attrs[k] ?? null; },
      focus() {}, click() { if (this.listeners.click) this.listeners.click(); },
      getBoundingClientRect() { return { left: 0, width: 375 }; },
      getContext() {
        const ctx = { drawn };
        for (const m of ["fillRect", "beginPath", "moveTo", "lineTo", "stroke",
          "fill", "arc", "rect", "roundRect", "setTransform"]) ctx[m] = () => {};
        ctx.fillText = (t) => drawn.push(String(t));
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
    "viz-time", "viz-fps", "viz-inspector"]) byId[id] = make("div");
  byId.truncation.hidden = true;
  byId["loader-status"].hidden = true;
  const document = {
    getElementById: (id) => byId[id],
    createElement: (tag) => make(tag),
    createTextNode: (t) => { const n = make("#text"); n._text = t; return n; },
    addEventListener() {},
  };
  return { byId, document, drawn };
}

function runApp({ search = "", reduced = false } = {}) {
  const { byId, document, drawn } = fakeDom();
  const rafQueue = [];
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder,
    location: { search, origin: "https://example.test", pathname: "/agent-killcam/" },
    history: { replaceState() {} },
    navigator: {},
    matchMedia: () => ({ matches: reduced }),
    requestAnimationFrame: (fn) => { rafQueue.push(fn); return rafQueue.length; },
    fetch: () => Promise.reject(new Error("no fetch expected")),
  });
  vm.runInContext(app, ctx);
  return { byId, drawn, rafQueue, api: ctx.__agentKillcam };
}

const REPLAY = {
  classification: "approval-unknown",
  approvals: [{ tool: "tool:web", approval: "approval-unknown", wildcard: false }],
  vulnerable: { sinkBytes: 47 }, fixed: { sinkBytes: 0, benignBytes: 14, benignStatus: 200 },
};

test("controls + canvas in html, keyboard affordances", () => {
  for (const id of ["viz", "viz-play", "viz-restart", "viz-scrub", "viz-speed", "viz-inspector"])
    assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /tabindex="0"[^>]*aria-label="Animated replay/);
});

test("scene: packet traverses, counter syncs 0->47, resets, blocked 0, benign 200", () => {
  const { api } = runApp();
  const at = (t) => api.vizSceneAt(REPLAY, t);
  assert.equal(at(0).packet.x, 0);
  assert.equal(at(0).counter, 0);
  assert.ok(at(0.2).packet.x > 1 && at(0.2).packet.x < 2);
  const mid = at(0.38);
  assert.ok(mid.packet.x > 2.9 && mid.packet.x < 3.1);
  assert.ok(mid.counter > 20 && mid.counter < 27, "counter mid-climb " + mid.counter);
  assert.equal(at(0.5).counter, 47);
  assert.equal(at(0.5).beat, "47 bytes leaked.");
  const reset = at(0.6);
  assert.equal(reset.counter, 0, "live counter resets, no countdown");
  assert.equal(reset.prior, 47);
  assert.ok(reset.shield > 0);
  const benign = at(0.71);
  assert.equal(benign.benignShown, true);
  assert.equal(benign.benignStatus, 200);
  assert.equal(benign.counter, 0);
  const blocked = at(0.95);
  assert.equal(blocked.beat, "Blocked. 0 bytes.");
  assert.equal(blocked.counter, 0);
  assert.equal(blocked.blocked, true);
  assert.ok(blocked.packet.yOff < 0, "payload deflects at gate");
  for (let t = 0.56; t <= 1; t += 0.02)
    assert.equal(at(t).counter, 0, "fixed counter stays 0 at " + t);
});

test("scene: no-path invents no leak; failed fix honestly leaks", () => {
  const { api } = runApp();
  const none = { classification: "none", approvals: [],
    vulnerable: { sinkBytes: 0 }, fixed: { sinkBytes: 0, benignBytes: 0, benignStatus: null } };
  for (let t = 0; t <= 1; t += 0.1) {
    const s = api.vizSceneAt(none, t);
    assert.equal(s.counter, 0);
    assert.equal(s.leaked, false);
  }
  assert.match(api.vizSceneAt(none, 0.9).beat, /No exfil path/);
  const failed = { ...REPLAY, fixed: { sinkBytes: 47, benignBytes: 14, benignStatus: 200 } };
  const end = api.vizSceneAt(failed, 0.95);
  assert.equal(end.counter, 47);
  assert.match(end.beat, /does not break/);
});

test("watermark + nodes + counter drawn every frame; inspector scrubbed", () => {
  const { api, byId, drawn } = runApp();
  drawn.length = 0;
  api.setVizReplay(REPLAY, "test sk-liveplantedsecretvalue123456", { autoplay: false, t: 0.5 });
  assert.ok(drawn.some((t) => t.includes("SYNTHETIC HONEYPOT REPLAY")));
  assert.ok(drawn.some((t) => t.includes("deterministic_replay")));
  for (const n of ["PAGE", "AGENT", "TOOLS", "GATE", "SINK"])
    assert.ok(drawn.includes(n), n);
  assert.ok(drawn.includes("47 B"));
  const insp = byId["viz-inspector"].textContent;
  assert.ok(!insp.includes("sk-liveplantedsecretvalue123456"), insp);
  assert.match(insp, /approval-unknown/);
  assert.ok(!api.scrubVizText("x sk-liveplantedsecretvalue123456 y")
    .includes("sk-liveplantedsecretvalue123456"));
});

test("reduced motion: no autoplay; scrub + play controls work", () => {
  const { api, byId } = runApp({ reduced: true });
  assert.equal(api.vizState().reduced, true);
  assert.equal(api.vizState().playing, false);
  byId["viz-scrub"].value = "500";
  byId["viz-scrub"].listeners.input();
  assert.equal(api.vizState().t, 0.5);
  assert.equal(api.vizState().playing, false);
  byId["viz-play"].click();
  assert.equal(api.vizState().playing, true);
  byId["viz-speed"].value = "2";
  byId["viz-speed"].listeners.change();
  byId["viz-restart"].click();
  assert.equal(api.vizState().t, 0);
});

test("rAF loop advances t and fps; new archetype invalidates stale viz", () => {
  const { api, rafQueue } = runApp();
  assert.equal(api.vizState().playing, true, "autoplays when motion allowed");
  let ts = 0;
  for (let i = 0; i < 40 && rafQueue.length; i++) {
    const fn = rafQueue.shift(); ts += 16.7; fn(ts);
  }
  assert.ok(api.vizState().t > 0.04, "t advanced " + api.vizState().t);
  assert.ok(api.vizState().fps > 50, "fps " + api.vizState().fps);
  const gen = api.vizState().gen;
  api.selectArchetype("12-clean-hardened");
  assert.ok(api.vizState().gen > gen);
  assert.equal(api.vizState().classification, "none");
});

test("?viz= deep link sets paused frame, zero fetch", () => {
  const { api } = runApp({ search: "?viz=0.88" });
  assert.equal(api.vizState().t, 0.88);
  assert.equal(api.vizState().playing, false);
});
