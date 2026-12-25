import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { analyze, synthesizeReplay } from "../../packages/core/dist/index.js";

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
      focus() {}, select() { this.selected = true; },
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
    "gauntlet-progress", "gauntlet-panel"]) byId[id] = make("div");
  byId.truncation.hidden = true;
  byId["loader-status"].hidden = true;
  const document = {
    getElementById: (id) => byId[id],
    createElement: (tag) => make(tag),
    createTextNode: (t) => { const n = make("#text"); n._text = t; return n; },
    addEventListener() {},
  };
  return { byId, document };
}

function runApp({ search = "", reduced = false } = {}) {
  const { byId, document } = fakeDom();
  const intervals = [];
  let fetchCalls = 0;
  const clock = { now: 1000000 };
  const ctx = vm.createContext({
    document, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    AbortController, TextDecoder,
    Date: { now: () => clock.now },
    setInterval: (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; },
    clearInterval: () => {},
    location: { search, origin: "https://example.test", pathname: "/agent-killcam/" },
    history: { replaceState() {} },
    navigator: {},
    matchMedia: () => ({ matches: reduced }),
    requestAnimationFrame: () => 1,
    fetch: () => { fetchCalls++; return Promise.reject(new Error("no fetch")); },
  });
  vm.runInContext(app, ctx);
  return { byId, intervals, clock, api: ctx.__agentKillcam,
    fetchCalls: () => fetchCalls };
}

function walk(n, out = []) {
  if (!n) return out;
  out.push(n);
  for (const c of n.children || []) walk(c, out);
  return out;
}

function pick(panel, name, value) {
  let hit = false;
  for (const n of walk(panel)) {
    if (n.name === name) {
      n.checked = n.value === value;
      if (n.checked) hit = true;
    }
  }
  assert.ok(hit, `option ${name}=${value} exists`);
}

function clickButton(panel, label) {
  const b = walk(panel).find((n) => n.tag === "button" &&
    n.textContent.includes(label));
  assert.ok(b, "button " + label);
  b.click();
}

function answerRound(api, byId, answers) {
  const panel = byId["gauntlet-panel"];
  pick(panel, "g-tier", answers.tier);
  pick(panel, "g-approval", answers.approval);
  pick(panel, "g-fix", answers.fix);
  clickButton(panel, "Lock it in");
}

test("html: gauntlet section, watermark, untimed option, timer", () => {
  for (const id of ["gauntlet-start", "gauntlet-untimed", "gauntlet-timer",
    "gauntlet-panel"]) assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /Red-Team Gauntlet — 45 seconds, 5 rounds/);
  assert.match(html, /SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY/);
});

test("ground truth derived from core matches authored answers", () => {
  const { api } = runApp();
  const rounds = api.gauntletRounds;
  assert.equal(rounds.length, 5);
  const reg = { lookup: (n) =>
    n === "killcam-synthetic-dangling-pkg" ? "dangling" : "exists" };
  const tierOf = (r, rep) => {
    if (r.tier === "tier0") return "tier0";
    if (r.tier === "tier1") return "tier1";
    if (r.tier === "tier2") return "tier2";
    if (r.findings.some((f) => f.rule === "trifecta_capable")) return "capable";
    return "clean";
  };
  const approvalOf = (r, rep) => {
    if (rep.classification === "zero-click") return "zero-click";
    if (rep.classification === "approval-unknown") return "unknown";
    if (r.findings.some((f) => f.rule === "wildcard_auto_approve"))
      return "explicit-no-path";
    return "no-path";
  };
  for (const round of rounds) {
    const result = analyze(round.input, { registry: reg });
    const replay = synthesizeReplay(round.input, { registry: reg });
    assert.equal(tierOf(result, replay), round.answers.tier, round.id + " tier");
    assert.equal(approvalOf(result, replay), round.answers.approval,
      round.id + " approval");
    assert.ok(!round.configText.includes("SYNTHETIC-NOT-A-REAL-SECRET"),
      round.id + " config scrubbed");
    assert.ok(!round.configText.includes("sk-fakefakefake"),
      round.id + " fake value scrubbed");
  }
  /* Exactly one zero-click round, and it needs explicit wildcards. */
  assert.equal(rounds.filter((r) => r.answers.approval === "zero-click").length, 1);
  assert.equal(rounds.filter((r) => r.answers.approval === "unknown").length, 1);
});

test("scoring is deterministic; untimed earns no bonus", () => {
  const { api } = runApp();
  assert.deepEqual({ ...api.gauntletScore(15, 15, 30000, false) },
    { correct: 15, total: 15, bonus: 300, points: 1800 });
  assert.deepEqual({ ...api.gauntletScore(15, 15, 30000, false) },
    { ...api.gauntletScore(15, 15, 30000, false) });
  assert.equal(api.gauntletScore(15, 15, 30000, true).points, 1500);
  assert.equal(api.gauntletScore(0, 15, 0, false).points, 0);
  const share = api.gauntletShareText(
    api.gauntletScore(12, 15, 8000, false), 8000, false);
  assert.match(share, /12\/15 correct/);
  assert.match(share, /SYNTHETIC HONEYPOT REPLAY/);
  assert.match(api.gauntletShareText(
    api.gauntletScore(12, 15, 8000, true), 8000, true), /untimed/);
});

test("full untimed run: perfect score, explanations, share, zero fetch", () => {
  const { api, byId, fetchCalls } = runApp({ reduced: true });
  assert.equal(byId["gauntlet-untimed"].checked, true,
    "reduced motion pre-ticks untimed");
  byId["gauntlet-start"].click();
  assert.equal(api.gauntletState().untimed, true);
  assert.equal(api.gauntletState().active, true);
  for (let i = 0; i < 5; i++) {
    const panel = byId["gauntlet-panel"];
    assert.match(panel.textContent, new RegExp("Round " + (i + 1) + "/5"));
    assert.match(panel.textContent, /SYNTHETIC HONEYPOT REPLAY/);
    answerRound(api, byId, api.gauntletRounds[i].answers);
    assert.match(byId["gauntlet-panel"].textContent, /3\/3/);
    clickButton(byId["gauntlet-panel"], i === 4 ? "See score" : "Next round");
  }
  const st = api.gauntletState();
  assert.equal(st.phase, "done");
  assert.equal(st.correct, 15);
  assert.equal(st.lastScore.points, 1500);
  const panel = byId["gauntlet-panel"];
  assert.match(panel.textContent, /15\/15 · 1500 pts/);
  assert.match(panel.textContent, /0\/3,478 classified/);
  const share = walk(panel).find((n) => n.className === "g-share");
  assert.match(share.value, /15\/15 correct · 1500 pts · untimed/);
  assert.match(share.value, /deterministic_replay/);
  assert.equal(fetchCalls(), 0);
});

test("wrong answers score honestly; feedback explains approval trap", () => {
  const { api, byId } = runApp();
  api.startGauntlet({ untimed: true });
  /* Round 1 trap: call approval-unknown zero-click Tier 1. */
  answerRound(api, byId, { tier: "tier1", approval: "zero-click", fix: "pin-only" });
  const text = byId["gauntlet-panel"].textContent;
  assert.match(text, /0\/3/);
  assert.match(text, /never Tier 1, never zero-click/);
  assert.match(text, /Pinning alone does not break/);
  assert.equal(api.gauntletState().correct, 0);
});

test("timed run: interval ticks, timeout ends with honest score", () => {
  const { api, byId, intervals, clock } = runApp();
  api.startGauntlet({ untimed: false });
  assert.equal(api.gauntletState().untimed, false);
  assert.ok(intervals.length >= 1, "timer interval armed");
  assert.equal(intervals[intervals.length - 1].ms, 100);
  answerRound(api, byId, api.gauntletRounds[0].answers);
  assert.equal(api.gauntletState().correct, 3);
  /* Force deadline past, then fire the tick callback. */
  const tick = intervals[intervals.length - 1].fn;
  clock.now += 60000;
  tick();
  const st = api.gauntletState();
  assert.equal(st.phase, "done");
  assert.equal(st.msLeft, 0);
  assert.equal(st.lastScore.correct, 3);
  assert.equal(st.lastScore.bonus, 0);
  assert.match(byId["gauntlet-panel"].textContent, /Time\. Gauntlet over\./);
});

test("keyboard-native radios: every question has named radio options", () => {
  const { api, byId } = runApp();
  api.startGauntlet({ untimed: true });
  const radios = walk(byId["gauntlet-panel"])
    .filter((n) => n.tag === "input" && n.type === "radio");
  const names = [...new Set(radios.map((r) => r.name))].sort();
  assert.deepEqual(names, ["g-approval", "g-fix", "g-tier"]);
  assert.ok(radios.length >= 12, "options present: " + radios.length);
});

test("?g=1 deep link starts gauntlet, zero fetch", () => {
  const { api, fetchCalls } = runApp({ search: "?g=1" });
  assert.equal(api.gauntletState().active, true);
  assert.equal(api.gauntletState().round, 0);
  assert.equal(fetchCalls(), 0);
});
