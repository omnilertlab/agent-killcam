import test from 'node:test'; import assert from 'node:assert';
import fs from 'node:fs'; import http from 'node:http';
const html=fs.readFileSync('web/index.html','utf8');
const meta=(k)=>{const m=html.match(new RegExp(`(?:property|name)="${k}" content="([^"]*)"`));return m?.[1]};
test('og/twitter exact claim + canonical',()=>{
 assert.equal(meta('og:url'),'https://omnilertlab.github.io/agent-killcam/');
 assert.ok(html.includes('<link rel="canonical" href="https://omnilertlab.github.io/agent-killcam/">'));
 for(const k of ['og:title','og:description','og:image','twitter:card','twitter:title','twitter:description','twitter:image']) assert.ok(meta(k),k);
 assert.equal(meta('twitter:card'),'summary_large_image');
 assert.ok(meta('og:description').includes('0/3,478 classified + 7 quarantined'));
 assert.ok(meta('og:description').includes('205/3,485'));
 assert.ok(!meta('og:description').includes('0/3,485'));
 assert.ok(meta('og:description').includes('replays the chain at 60fps'));
 assert.ok(!/\b(only|first|unique|best)\b/i.test(meta('og:description')+meta('og:title')),'no fake uniqueness');
 assert.equal(meta('og:image'),'https://omnilertlab.github.io/agent-killcam/og.png');
 assert.equal(meta('og:image:width'),'1200'); assert.equal(meta('og:image:height'),'630');
});
test('og image 1200x630 png',()=>{
 const b=fs.readFileSync('web/og.png'); assert.equal(b.readUInt32BE(16),1200); assert.equal(b.readUInt32BE(20),630);
 assert.ok(b.length<1024*1024);
});
test('local crawler sim X/Slack/Discord',async()=>{
 const srv=http.createServer((req,res)=>{
   const f=req.url==='/'?'web/index.html':req.url==='/og.png'?'web/og.png':null;
   if(!f){res.writeHead(404);return res.end()}
   res.writeHead(200,{'content-type':f.endsWith('.png')?'image/png':'text/html','cache-control':'public, max-age=600'});
   res.end(fs.readFileSync(f));});
 await new Promise(r=>srv.listen(0,r)); const port=srv.address().port;
 try{ for(const ua of ['Twitterbot/1.0','Slackbot-LinkExpanding 1.0','Discordbot/2.0']){
   const r=await fetch(`http://127.0.0.1:${port}/`,{headers:{'user-agent':ua}});
   assert.equal(r.status,200); const t=await r.text(); assert.ok(t.includes('og:image')); assert.ok(t.includes('twitter:card'));
   const img=await fetch(`http://127.0.0.1:${port}/og.png`,{headers:{'user-agent':ua}});
   assert.equal(img.status,200); assert.equal(img.headers.get('content-type'),'image/png');
 }} finally{srv.close()}
});
