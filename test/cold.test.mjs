import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const html = readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
test("hero honest positioning, no uniqueness claim", () => {
  assert.match(html, /Other scanners list findings\. agent-killcam replays the\s+chain at 60fps, then proves the fix/);
  assert.doesNotMatch(html, /\b(only|first|unique|best) (scanner|tool|replay)\b/i);
});
test("hero 5-second demo trace links", () => {
  for (const s of ["11-trifecta-capable", "05-wildcard-auto-approve", "01-curl-pipe-shell"])
    assert.ok(html.includes(`href="?a=${s}"`), s);
});
test("inline favicon, no 404 cold error", () => {
  assert.match(html, /rel="icon" href="data:image\/svg\+xml,/);
});
