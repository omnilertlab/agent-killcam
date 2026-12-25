#!/usr/bin/env node
// Phase 33: stage a self-contained npm package (build only, never publishes).
// The monorepo CLI imports ../../core/dist and ../../parsers/dist; a tarball
// of packages/cli alone would be broken. Staging vendors core+parsers dist
// inside the package and rewrites those two imports, so the published
// artifact has zero runtime dependencies and no outside-package imports.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync, chmodSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const out = resolve(process.argv[2] ?? join(root, "release", "agent-killcam"));
if (out === root || !out.includes("release") && !out.includes("tmp")) {
  console.error(`refusing to stage into ${out}`); process.exit(3);
}
rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "dist"), { recursive: true });
mkdirSync(join(out, "bin"), { recursive: true });

// Vendor core + parsers (JS + types only, deterministic sorted copy).
for (const pkg of ["core", "parsers"]) {
  const src = join(root, "packages", pkg, "dist");
  const dst = join(out, "vendor", pkg);
  mkdirSync(dst, { recursive: true });
  for (const f of readdirSync(src).sort()) {
    if (f.endsWith(".js") || f.endsWith(".d.ts")) cpSync(join(src, f), join(dst, f));
  }
}

// CLI entry with imports rewritten into the package.
let cli = readFileSync(join(root, "packages/cli/dist/cli.js"), "utf8");
const before = cli;
cli = cli.replaceAll("../../core/dist/index.js", "../vendor/core/index.js")
         .replaceAll("../../parsers/dist/index.js", "../vendor/parsers/index.js");
if (cli === before || cli.includes("../../")) {
  console.error("import rewrite failed: outside-package import remains"); process.exit(3);
}
writeFileSync(join(out, "dist/cli.js"), cli);
cpSync(join(root, "packages/cli/dist/cli.d.ts"), join(out, "dist/cli.d.ts"));
cpSync(join(root, "packages/cli/bin/agent-killcam.js"), join(out, "bin/agent-killcam.js"));
chmodSync(join(out, "bin/agent-killcam.js"), 0o755);
cpSync(join(root, "LICENSE"), join(out, "LICENSE"));

const cliPkg = JSON.parse(readFileSync(join(root, "packages/cli/package.json"), "utf8"));
const pkg = {
  name: "agent-killcam",
  version: cliPkg.version,
  description: cliPkg.description,
  type: "module",
  license: "MIT",
  bin: { "agent-killcam": "bin/agent-killcam.js" },
  main: "dist/cli.js",
  types: "dist/cli.d.ts",
  exports: { ".": { types: "./dist/cli.d.ts", default: "./dist/cli.js" } },
  files: ["bin", "dist", "vendor", "README.md", "LICENSE"],
  engines: { node: ">=18" },
  repository: { type: "git", url: "git+https://github.com/omnilertlab/agent-killcam.git" },
  homepage: "https://github.com/omnilertlab/agent-killcam",
  publishConfig: { access: "public", provenance: true },
  keywords: ["mcp", "claude-code", "cursor", "prompt-injection", "supply-chain", "security"],
};
writeFileSync(join(out, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
writeFileSync(join(out, "README.md"), `# agent-killcam

Replay how untrusted inputs can hijack MCP / rulefile setups
(\`CLAUDE.md\`, \`SKILL.md\`, \`.mcp.json\`, \`.cursorrules\`). Offline by
default; no telemetry; dangling-package status is "unknown" unless
\`--registry-online\` is passed explicitly.

\`\`\`sh
npx agent-killcam scan .
npx agent-killcam scan .mcp.json --fix
npx agent-killcam scan .mcp.json --replay
\`\`\`

Exit codes: 0 clean, 1 tier-2 findings or incomplete scan,
2 tier-0/tier-1 findings, 3 usage/IO error. Replays are synthetic
honeypot replays (\`agent_mode: deterministic_replay\`), not wild
telemetry, and the watermark cannot be disabled.

Corpus context (popular-repo-biased sample):
Tier 1 zero-click 0/3,478 classified + 7 quarantined unverified;
Tier 0 11/3,485; Tier 2 205/3,485.

Published with npm OIDC provenance from GitHub Actions; verify with
\`npm audit signatures\` in a project that installs this package.
`);
console.log(`staged ${pkg.name}@${pkg.version} -> ${out}`);
