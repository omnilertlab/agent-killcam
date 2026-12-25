/* Phase 24 automated mobile/accessibility audit (manual, needs Chrome).
   Usage: node web/a11y-audit.mjs
   Env: CHROME_BIN overrides the browser binary.
   Checks at 320/375/768px: no horizontal overflow, every visible
   interactive target >= 44px tall, skip link is first Tab stop and
   visible on focus, reduced-motion pauses replay + pre-ticks untimed,
   gauntlet options are 44px. Writes evidence/phase24-<w>.png.
   Exit 1 on any failure. No network: loads the local file only. */
import { spawn } from "node:child_process";
import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = dirname(fileURLToPath(import.meta.url));
function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  const cache = join(process.env.HOME || "", ".cache", "ms-playwright");
  if (existsSync(cache)) {
    for (const d of readdirSync(cache).sort().reverse()) {
      const p = join(cache, d, "chrome-linux64", "chrome");
      if (d.startsWith("chromium-") && existsSync(p)) return p;
    }
  }
  for (const p of ["/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome"]) if (existsSync(p)) return p;
  throw new Error("no Chrome found; set CHROME_BIN");
}
const url = "file://" + join(web, "index.html") + "?score=1&viz=0.88";
const chrome = spawn(findChrome(), ["--headless=new", "--no-sandbox",
  "--disable-gpu", "--remote-debugging-port=0",
  "--remote-debugging-address=127.0.0.1", "about:blank"],
  { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((res, rej) => {
  let b = "";
  chrome.stderr.on("data", (d) => {
    b += d;
    const m = b.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) res(m[1]);
  });
  setTimeout(() => rej(new Error("chrome start timeout: " + b)), 20000);
});
const port = new URL(wsUrl).port;
const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
const ws = new WebSocket(list[0].webSocketDebuggerUrl);
await new Promise((r) => { ws.onopen = r; });
let id = 0;
const pending = new Map();
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
};
const send = (method, params = {}) => new Promise((r) => {
  const i = ++id; pending.set(i, r);
  ws.send(JSON.stringify({ id: i, method, params }));
});
async function ev(expr) {
  const r = await send("Runtime.evaluate",
    { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.result?.exceptionDetails) {
    throw new Error(JSON.stringify(r.result.exceptionDetails));
  }
  return r.result?.result?.value;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (ok, label) => {
  console.log((ok ? "PASS " : "FAIL ") + label);
  if (!ok) failures++;
};
await send("Page.enable");
await send("Runtime.enable");

for (const w of [320, 375, 768]) {
  await send("Emulation.setDeviceMetricsOverride",
    { width: w, height: 900, deviceScaleFactor: 1, mobile: w < 500 });
  await send("Page.navigate", { url });
  await sleep(1600);
  const r = await ev(`(() => {
    const over = [...document.querySelectorAll('*')]
      .filter(e => e.getBoundingClientRect().right > innerWidth + 1)
      .map(e => e.tagName + '#' + e.id);
    /* Checkbox/radio target = its wrapping label (the clickable area). */
    const small = [...document.querySelectorAll(
      'button,input,select,textarea,[tabindex],label.file-label,.g-opt')]
      .map(e => (e.type === 'checkbox' || e.type === 'radio') &&
        e.closest('label') ? e.closest('label') : e)
      .filter((e, i, a) => a.indexOf(e) === i)
      .filter(e => { const b = e.getBoundingClientRect();
        return b.width > 0 && b.height < 44; })
      .map(e => (e.id || e.className) + ':' +
        Math.round(e.getBoundingClientRect().height));
    return { innerWidth, scrollWidth: document.documentElement.scrollWidth,
      over, small,
      scoreW: Math.round(document.getElementById('scorecard-canvas')
        .getBoundingClientRect().width) };
  })()`);
  check(r.scrollWidth <= r.innerWidth && r.over.length === 0,
    `${w}px no horizontal overflow (scroll ${r.scrollWidth}/${r.innerWidth}` +
    (r.over.length ? " over: " + r.over.join(",") : "") + ")");
  check(r.small.length === 0,
    `${w}px all targets >=44px` +
    (r.small.length ? " small: " + r.small.join(",") : ""));
  check(r.scoreW <= w, `${w}px scorecard preview scales (${r.scoreW}px)`);
  const shot = await send("Page.captureScreenshot",
    { format: "png", captureBeyondViewport: true });
  writeFileSync(join(web, "evidence", `phase24-${w}.png`),
    Buffer.from(shot.result.data, "base64"));
  console.log(`  screenshot evidence/phase24-${w}.png`);
}

/* Keyboard: first Tab stop is the skip link, visible when focused. */
await send("Emulation.setDeviceMetricsOverride",
  { width: 375, height: 900, deviceScaleFactor: 1, mobile: true });
await send("Page.navigate", { url });
await sleep(1200);
await ev("document.body.focus()");
for (const type of ["keyDown", "keyUp"]) {
  await send("Input.dispatchKeyEvent",
    { type, key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
}
await sleep(200);
const focus = await ev(`(() => { const a = document.activeElement;
  const b = a.getBoundingClientRect();
  return { cls: a.className, text: a.textContent.trim(),
    top: Math.round(b.top), h: Math.round(b.height),
    outline: getComputedStyle(a).outlineWidth }; })()`);
check(focus.cls === "skip" && focus.top >= 0 && focus.h >= 44,
  "first Tab stop is visible 44px skip link: " + JSON.stringify(focus));

/* Gauntlet options are 44px targets once a round is rendered. */
await ev("document.getElementById('gauntlet-start').click()");
await sleep(300);
const opts = await ev(`[...document.querySelectorAll('.g-opt')]
  .map(e => Math.round(e.getBoundingClientRect().height))`);
check(opts.length > 0 && opts.every((h) => h >= 44),
  "gauntlet options >=44px: " + opts.join(","));

/* Reduced motion: replay does not autoplay, untimed pre-ticked. */
await send("Emulation.setEmulatedMedia", { features: [
  { name: "prefers-reduced-motion", value: "reduce" }] });
await send("Page.navigate", { url: "file://" + join(web, "index.html") });
await sleep(1400);
const rm = await ev(`({ play: document.getElementById('viz-play').textContent,
  untimed: document.getElementById('gauntlet-untimed').checked })`);
check(rm.play === "Play" && rm.untimed === true,
  "reduced motion: replay paused + gauntlet untimed " + JSON.stringify(rm));

ws.close();
chrome.kill();
console.log(failures ? failures + " FAILURES" : "ALL A11Y AUDIT CHECKS PASS");
process.exit(failures ? 1 : 0);
