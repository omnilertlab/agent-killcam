import { test } from 'node:test'; import assert from 'node:assert'; import fs from 'node:fs'; import zlib from 'node:zlib'; import { execFileSync } from 'node:child_process';
const R = new URL('..', import.meta.url).pathname;
test('asset budgets', () => {
  const gz = f => zlib.gzipSync(fs.readFileSync(R + f)).length;
  assert.ok(gz('web/app.js') < 120000, 'app gzip ' + gz('web/app.js'));
  assert.ok(gz('web/index.html') + gz('web/style.css') < 20000);
  assert.ok(fs.statSync(R + 'docs/assets/killcam-loop.webp').size < 8e6);
  assert.ok(fs.statSync(R + 'docs/assets/killcam-loop.gif').size < 8e6);
});
test('no telemetry / external requests in web shell', () => {
  const html = fs.readFileSync(R + 'web/index.html', 'utf8');
  assert.ok(!/gtag|plausible|analytics\.|mixpanel|segment/.test(html));
  assert.ok(!/src="https?:|href="https?:\/\/[^"]*\.(js|css)/.test(html));
});
test('local load test 200 req 0 errors', () => {
  const out = JSON.parse(execFileSync('node', [R + 'scripts/load-test.mjs', '200'], { encoding: 'utf8' }));
  assert.equal(out.errors, 0); assert.ok(out.rps > 20, JSON.stringify(out));
});
