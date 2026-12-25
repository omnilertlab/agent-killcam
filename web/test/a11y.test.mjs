import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const html = readFileSync(join(web, "index.html"), "utf8");
const css = readFileSync(join(web, "style.css"), "utf8");
const src = readFileSync(join(web, "src", "app.src.js"), "utf8");

function luminance(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function ratio(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
function cssVar(name) {
  const m = css.match(new RegExp("--" + name + ":(#[0-9a-f]{6})", "i"));
  assert.ok(m, "css var --" + name);
  return m[1];
}

test("landmarks, skip link, heading order, labelled sections", () => {
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<a class="skip" href="#main">Skip to main content<\/a>/);
  assert.match(html, /<main id="main" tabindex="-1">/);
  assert.match(html, /<header class="top">/);
  assert.match(html, /<footer>/);
  assert.ok(html.indexOf("<h1>") < html.indexOf("<h2"),
    "h1 must precede h2s");
  assert.equal((html.match(/<h1>/g) || []).length, 1, "exactly one h1");
  for (const id of ["viz-h", "stats-h", "arch-h", "gauntlet-h", "patch-h",
    "score-h", "scan-h"]) {
    assert.ok(html.includes(`aria-labelledby="${id}"`), id + " labelledby");
    assert.ok(html.includes(`<h2 id="${id}">`), id + " heading");
  }
  assert.doesNotMatch(html, /user-scalable=no|maximum-scale/);
});

test("every form control has a programmatic label", () => {
  for (const id of ["repo", "filename", "input", "viz-scrub", "viz-speed",
    "gauntlet-untimed", "files"]) {
    assert.ok(html.includes(`for="${id}"`), "label for " + id);
  }
  assert.match(html, /id="drop"[^>]*role="button"[^>]*aria-label="Drop config/);
});

test("live regions are small summaries, not whole panels or per-frame text", () => {
  for (const id of ["viz-status", "archetype-status", "gauntlet-status",
    "scan-status", "scorecard-status", "loader-status"]) {
    const tag = html.match(new RegExp(`<[^>]*id="${id}"[^>]*>`));
    assert.ok(tag, id + " exists");
    assert.match(tag[0], /aria-live="polite"/, id + " polite");
  }
  for (const id of ["viz-inspector", "archetype-panel", "gauntlet-panel",
    "results"]) {
    const tag = html.match(new RegExp(`<[^>]*id="${id}"[^>]*>`));
    assert.ok(tag, id + " exists");
    assert.doesNotMatch(tag[0], /aria-live/,
      id + " must not announce wholesale");
  }
  assert.match(src, /function announce\(id, text\)/);
  assert.match(src, /announce\("viz-status"/);
  assert.match(src, /announce\("gauntlet-status"/);
  assert.match(src, /announce\("archetype-status"/);
  assert.match(src, /announce\("scan-status"/);
  // Visual timer must not be read out every 100ms.
  assert.match(html, /id="gauntlet-timer"[^>]*aria-hidden="true"/);
});

test("canvas text alternatives", () => {
  assert.match(html, /id="viz"[^>]*role="img"[^>]*aria-describedby="viz-desc"/);
  assert.match(html, /id="viz-desc" class="sr-only"/);
  assert.match(html, /47-byte canary/);
  assert.match(html, /id="scorecard-canvas"[^>]*role="img"/);
  assert.match(html, /Copy scorecard text/);
  // Dynamic scorecard aria-label carries the full text equivalent.
  assert.match(src, /canvas\.setAttribute\("aria-label",\s*\n?\s*scorecardText\(data\)/);
});

test("touch targets at least 44px in CSS", () => {
  for (const sel of ["button{", ".tabs button{", "#viz-scrub{", ".g-opt{",
    ".gauntlet-untimed{", ".file-label{"]) {
    const i = css.indexOf(sel);
    assert.ok(i >= 0, sel + " rule");
    assert.match(css.slice(i, i + 320), /min-height:44px|height:44px/,
      sel + " 44px target");
  }
  assert.match(css, /\.g-opt input\{width:24px;height:24px/);
  assert.match(css, /\.gauntlet-untimed input\{width:24px;height:24px/);
});

test("focus visible, reduced motion, forced colors, sr-only", () => {
  assert.match(css, /:focus-visible\{outline:3px solid var\(--amber\)/);
  assert.match(css, /@media \(prefers-reduced-motion:reduce\)/);
  assert.match(css, /animation:none!important/);
  assert.match(css, /@media \(forced-colors:active\)/);
  assert.match(css, /\.sr-only\{position:absolute;width:1px/);
  assert.match(css, /\.skip:focus\{top:0\}/);
  assert.match(src, /function reducedMotion\(\)/);
  assert.match(src, /mq\.addEventListener\("change"/,
    "reduced-motion changes pause the replay live");
  assert.match(src, /reduced motion is on and this file is animated/,
    "animated exports warn under reduced motion");
});

test("contrast ratios meet WCAG AA for text", () => {
  const bg = cssVar("bg"), panel = cssVar("panel");
  for (const name of ["text", "muted", "red", "grn", "amber", "blue"]) {
    const c = cssVar(name);
    assert.ok(ratio(c, bg) >= 4.5, `${name} on bg ${ratio(c, bg).toFixed(2)}`);
    assert.ok(ratio(c, panel) >= 4.5,
      `${name} on panel ${ratio(c, panel).toFixed(2)}`);
  }
  assert.ok(ratio("#04140c", cssVar("grn")) >= 4.5, "button text on green");
  // Canvas muted text uses the same AA colour, not the old dimmer one.
  assert.ok(!src.includes("#7d8aa0"), "old low-contrast canvas muted gone");
  assert.ok(src.includes("#93a4bd"), "canvas muted matches CSS muted");
});

test("WebM fallback is preflighted, not tap-and-fail", () => {
  assert.match(html, /id="scorecard-webm"[^>]*aria-describedby="scorecard-webm-note"/);
  assert.match(html, /id="scorecard-webm-note"/);
  assert.match(src, /function webmMime\(canvas\)/);
  assert.match(src, /scoreState\.webmUnsupported = true/);
  assert.match(src, /WebM recording is not supported in this/);
  assert.match(src, /id === "scorecard-webm" && scoreState\.webmUnsupported/,
    "gauntlet unlock must not re-enable an unsupported WebM button");
});

test("no horizontal-overflow hazards; size budget", () => {
  assert.match(css, /canvas,pre\{max-width:100%\}/);
  assert.match(css, /code\{overflow-wrap:anywhere\}/);
  assert.match(css, /input\[type=text\]\{[^}]*min-width:0/);
  const total = ["index.html", "style.css", "app.js"]
    .reduce((n, f) => n + gzipSync(readFileSync(join(web, f))).length, 0);
  assert.ok(total < 120 * 1024, "gzip total " + total + " under 120KB");
});
