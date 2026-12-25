#!/usr/bin/env node
// Phase 33: verify the staged package + release workflow before any publish.
// Fails closed (exit 3) on: outside imports, runtime deps, install hooks,
// private flag, missing provenance config, unpinned actions, long-lived
// npm tokens, id-token outside the publish job, version drift.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dir = resolve(process.argv[2] ?? join(root, "release", "agent-killcam"));
const fail = (m) => { console.error(`verify-release: FAIL ${m}`); process.exit(3); };

const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
if (pkg.private) fail("staged package is private");
if (pkg.dependencies && Object.keys(pkg.dependencies).length) fail("runtime dependencies present");
for (const h of ["preinstall", "install", "postinstall", "prepare"])
  if (pkg.scripts?.[h]) fail(`install hook ${h} present`);
if (pkg.publishConfig?.provenance !== true) fail("publishConfig.provenance != true");
if (pkg.publishConfig?.access !== "public") fail("publishConfig.access != public");
if (pkg.license !== "MIT") fail("license != MIT");
if (pkg.repository?.url !== "git+https://github.com/omnilertlab/agent-killcam.git")
  fail("repository.url must match the GitHub repo exactly (provenance)");
const cliSrc = readFileSync(join(root, "packages/cli/src/cli.ts"), "utf8");
const version = cliSrc.match(/VERSION = "([^"]+)"/)?.[1];
if (pkg.version !== version) fail(`version drift pkg=${pkg.version} cli=${version}`);

const walk = (d) => readdirSync(d).flatMap((f) => {
  const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p];
});
const files = walk(dir).map((p) => p.slice(dir.length + 1)).sort();
for (const f of files) {
  if (/^(research|gates|STATE|PRUNE|launch|prototype|honeypot|web|action)/.test(f))
    fail(`non-package file staged: ${f}`);
  if (f.endsWith(".js")) {
    const src = readFileSync(join(dir, f), "utf8");
    for (const m of src.matchAll(/from "([^"]+)"/g)) {
      const spec = m[1];
      if (!spec.startsWith("node:") && !(spec.startsWith("./") || spec.startsWith("../")) || spec.includes("../../"))
        fail(`${f} imports outside package: ${spec}`);
    }
  }
}
if (!files.includes("bin/agent-killcam.js") || !files.includes("LICENSE") || !files.includes("README.md"))
  fail("bin/LICENSE/README missing");

const wf = readFileSync(join(root, ".github/workflows/release.yml"), "utf8");
if (/NPM_TOKEN|NODE_AUTH_TOKEN|secrets\./.test(wf)) fail("long-lived token reference in workflow");
for (const m of wf.matchAll(/uses: (\S+)/g))
  if (!/@[0-9a-f]{40}$/.test(m[1])) fail(`unpinned action: ${m[1]}`);
if (!/id-token: write/.test(wf)) fail("id-token: write missing");
if ((wf.match(/id-token: write/g) ?? []).length !== 1) fail("id-token: write must appear once (publish job)");
if (!/npm publish --provenance --access public/.test(wf)) fail("publish must use --provenance");
if (!/dry_run/.test(wf) || !/npm pack --dry-run/.test(wf)) fail("dry-run path missing");
if (/pull_request/.test(wf)) fail("release workflow must not run on pull_request");
if (!/node-version: "24"/.test(wf) || !/npm >= 11\.5\.1 required/.test(wf))
  fail("workflow must run Node 24 and fail closed below npm 11.5.1 (OIDC)");
if (!/environment: npm-publish/.test(wf))
  fail("publish job must use the protected npm-publish environment");
if (!/tag-parity\.mjs/.test(wf)) fail("publish job must check tag/version parity");
console.log(`verify-release: PASS ${pkg.name}@${pkg.version} files=${files.length}`);
