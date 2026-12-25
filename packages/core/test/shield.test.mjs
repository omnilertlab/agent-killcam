import test from "node:test"; import assert from "node:assert/strict";
import { shieldSpec, shieldSvg, shieldMarkdown, shieldEndpoint, escapeXml, countsFromFindings } from "../dist/shield.js";
test("honest colors/counts",()=>{
 assert.equal(shieldSpec({}).message,"0 lethal chains"); assert.equal(shieldSpec({}).color,"#1a7f37");
 assert.match(shieldSpec({tier1:2}).message,/2 lethal chains/); assert.equal(shieldSpec({tier1:1}).color,"#b42318");
 assert.match(shieldSpec({tier0:1}).message,/tier-0/); assert.match(shieldSpec({tier2:3}).message,/3 mutable/);
 assert.equal(shieldSpec({complete:false}).message,"scan incomplete");
 assert.match(shieldSpec({capable:1}).message,/approval-unknown/);
 assert.notEqual(shieldSpec({tier2:1}).color,"#1a7f37");
});
test("svg self-contained escaped no script/external",()=>{
 const svg=shieldSvg({}); assert.match(svg,/<svg/); assert.match(svg,/0 lethal chains/);
 assert.ok(!/<script|href=|url\(|@import/.test(svg));
 assert.equal(escapeXml('<a href="x">&\''),"&lt;a href=&quot;x&quot;&gt;&amp;&apos;");
 assert.ok(!shieldSvg({tier1:1}).includes("0 lethal"));
});
test("markdown canonical only, path sanitized",()=>{
 const md=shieldMarkdown({},'../../etc/passwd'); assert.ok(md.includes("](agent-killcam-shield.svg)"));
 assert.ok(md.endsWith("](https://github.com/omnilertlab/agent-killcam)"));
 assert.equal((md.match(/https:/g)||[]).length,1);
 assert.ok(shieldMarkdown({tier2:2}).includes("2 mutable defaults"));
});
test("endpoint + counts",()=>{
 assert.deepEqual(countsFromFindings([{tier:0},{tier:2},{tier:2},{tier:3}]),
  {tier0:1,tier1:0,tier2:2,capable:1,quarantine:0,complete:true});
 assert.equal(shieldEndpoint({}).schemaVersion,1);
});
