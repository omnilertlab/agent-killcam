// Local static load test: serves web/ + docs/assets, hammers concurrently.
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import zlib from 'node:zlib';
const root = path.resolve(import.meta.dirname, '..');
const files = { '/': 'web/index.html', '/app.js': 'web/app.js', '/style.css': 'web/style.css', '/killcam-loop.webp': 'docs/assets/killcam-loop.webp' };
const cache={}; const srv = http.createServer((req, res) => {
  const f = files[req.url]; if (!f) { res.writeHead(404); return res.end(); }
  const body = cache[f] ??= fs.readFileSync(path.join(root, f));
  const gz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  res.writeHead(200, { 'content-type': f.endsWith('.js') ? 'text/javascript' : f.endsWith('.css') ? 'text/css' : f.endsWith('.webp') ? 'image/webp' : 'text/html',
    'cache-control': req.url === '/' ? 'public, max-age=600' : 'public, max-age=86400, stale-while-revalidate=604800',
    ...(gz && !f.endsWith('.webp') ? { 'content-encoding': 'gzip' } : {}) });
  res.end(gz && !f.endsWith('.webp') ? zlib.gzipSync(body) : body);
});
await new Promise(r => srv.listen(0, r));
const port = srv.address().port, N = Number(process.argv[2] || 500), C = 50;
let done = 0, errors = 0, bytes = 0; const t0 = Date.now(); const lat = [];
async function worker() { while (done < N) { const i = done++; const u = Object.keys(files)[i % 4]; const s = Date.now();
  try { const r = await fetch(`http://127.0.0.1:${port}${u}`, { headers: { 'accept-encoding': 'gzip' } });
    const b = await r.arrayBuffer(); bytes += b.byteLength; if (!r.ok) errors++; lat.push(Date.now() - s);
  } catch { errors++; } } }
await Promise.all(Array.from({ length: C }, worker)); srv.close();
lat.sort((a, b) => a - b);
const out = { requests: N, concurrency: C, errors, ms: Date.now() - t0, rps: Math.round(N / ((Date.now() - t0) / 1000)), p50: lat[Math.floor(lat.length / 2)], p95: lat[Math.floor(lat.length * .95)], bytes };
console.log(JSON.stringify(out));
if (errors) process.exit(1);
