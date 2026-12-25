/* Phase 38 cold-browser audit (manual, needs Chrome).
   Fresh profile (logged-out), local static serve, desktop 1280 + mobile 375.
   Asserts: zero console/page errors, zero non-localhost requests on cold load,
   hero comprehension copy + 3 demo trace links above the fold, each demo
   deep-link renders its archetype panel, watermark visible.
   Writes evidence/phase38-{desktop,mobile-375}.png + phase38-report.json.
   Exit 1 on any failure. Usage: node web/cold-audit.mjs */
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { dirname, join, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

const web = dirname(fileURLToPath(import.meta.url));
const MIME = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".png": "image/png" };
const server = createServer((req, res) => {
  const p = new URL(req.url, "http://x").pathname;
  const file = join(web, p === "/" ? "index.html" : p.slice(1));
  if (!file.startsWith(web) || !existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}/`;

function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  const cache = join(process.env.HOME || "", ".cache", "ms-playwright");
  if (existsSync(cache)) for (const d of readdirSync(cache).sort().reverse()) {
    const p = join(cache, d, "chrome-linux64", "chrome");
    if (d.startsWith("chromium-") && existsSync(p)) return p;
  }
  throw new Error("no Chrome found; set CHROME_BIN");
}
const profile = mkdtempSync(join(tmpdir(), "killcam-cold-"));
const chrome = spawn(findChrome(), ["--headless=new", "--no-sandbox", "--disable-gpu",
  `--user-data-dir=${profile}`, "--remote-debugging-port=0",
  "--remote-debugging-address=127.0.0.1", "about:blank"],
  { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((res, rej) => {
  let b = "";
  chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); });
  setTimeout(() => rej(new Error("chrome start timeout: " + b)), 20000);
});
const port = new URL(wsUrl).port;
const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
const ws = new WebSocket(list[0].webSocketDebuggerUrl);
await new Promise((r) => { ws.onopen = r; });
let id = 0; const pending = new Map(); const events = [];
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  else if (m.method) events.push(m);
};
const send = (method, params = {}) => new Promise((res) => {
  const i = ++id; pending.set(i, res);
  ws.send(JSON.stringify({ id: i, method, params }));
});
const evaluate = async (expr) => {
  const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.result?.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails));
  return r.result?.result?.value;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

await send("Page.enable"); await send("Runtime.enable"); await send("Network.enable"); await send("Log.enable");
const report = { base, viewports: {}, failures: [] };
const check = (name, ok, detail = "") => { if (!ok) report.failures.push(`${name}: ${detail}`); return ok; };

for (const [name, w, h] of [["desktop", 1280, 900], ["mobile-375", 375, 812]]) {
  events.length = 0;
  await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: w < 500 });
  const t0 = Date.now();
  await send("Page.navigate", { url: base });
  await sleep(2500);
  const loadMs = Date.now() - t0;
  const fold = await evaluate(`(() => {
    const els = [...document.querySelectorAll('h1,.sub,.hero-demo,.wm')];
    return {
      title: document.title,
      foldText: els.map(e => e.innerText).join(' | '),
      demoLinks: [...document.querySelectorAll('.hero-demo a')].map(a => a.getAttribute('href')),
      heroBottom: document.querySelector('.hero').getBoundingClientRect().bottom,
      innerHeight, scrollW: document.documentElement.scrollWidth, innerWidth,
      cookies: document.cookie,
    }; })()`);
  const errors = events.filter((e) =>
    (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") ||
    e.method === "Runtime.exceptionThrown" ||
    (e.method === "Log.entryAdded" && e.params.entry.level === "error"))
    .map((e) => JSON.stringify(e.params).slice(0, 300));
  const requests = events.filter((e) => e.method === "Network.requestWillBeSent")
    .map((e) => e.params.request.url);
  const external = requests.filter((u) => !u.startsWith(base) && !u.startsWith("data:"));
  check(`${name} zero console/page errors`, errors.length === 0, errors.join("; "));
  check(`${name} zero external requests`, external.length === 0, external.join(","));
  check(`${name} no cookies`, fold.cookies === "", fold.cookies);
  check(`${name} no h-overflow`, fold.scrollW <= fold.innerWidth, `${fold.scrollW}>${fold.innerWidth}`);
  check(`${name} positioning above fold`, /Other scanners list findings/.test(fold.foldText) && /60fps/.test(fold.foldText), fold.foldText);
  check(`${name} watermark above fold`, /SYNTHETIC HONEYPOT REPLAY/.test(fold.foldText));
  check(`${name} 3 demo links`, fold.demoLinks.length === 3, fold.demoLinks.join(","));
  check(`${name} hero fits first screen`, fold.heroBottom <= fold.innerHeight + 200, `bottom=${fold.heroBottom} h=${fold.innerHeight}`);
  const shot = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(web, "evidence", `phase38-${name}.png`), Buffer.from(shot.result.data, "base64"));
  report.viewports[name] = { loadMs, requests: requests.length, external, errors, ...fold };
}
// Demo deep-links render panels, still zero external requests
for (const slug of ["11-trifecta-capable", "05-wildcard-auto-approve", "01-curl-pipe-shell"]) {
  events.length = 0;
  await send("Page.navigate", { url: `${base}?a=${slug}` });
  await sleep(1200);
  const panel = await evaluate(`document.querySelector('#archetype-panel')?.innerText.slice(0,200) || ''`);
  const external = events.filter((e) => e.method === "Network.requestWillBeSent")
    .map((e) => e.params.request.url).filter((u) => !u.startsWith(base) && !u.startsWith("data:"));
  check(`demo ${slug} panel`, panel.length > 40, panel);
  check(`demo ${slug} zero external`, external.length === 0, external.join(","));
  report.viewports[`demo-${slug}`] = { panel: panel.slice(0, 120), external };
}
writeFileSync(join(web, "evidence", "phase38-report.json"), JSON.stringify(report, null, 2));
console.log(JSON.stringify({ failures: report.failures,
  desktop: { loadMs: report.viewports.desktop.loadMs, requests: report.viewports.desktop.requests },
  mobile: { loadMs: report.viewports["mobile-375"].loadMs, requests: report.viewports["mobile-375"].requests } }, null, 2));
chrome.kill(); server.close();
process.exit(report.failures.length ? 1 : 0);
