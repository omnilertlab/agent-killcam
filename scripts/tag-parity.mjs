#!/usr/bin/env node
// Phase 34 (Neon Phase-33 carry): a publish tag must match the staged
// package version exactly (v<version>). Manual dispatch publish has no
// tag, so it must state the version explicitly via EXPECTED_VERSION and
// pass through the protected npm-publish environment instead.
// Usage: REF_NAME=v0.1.0 node scripts/tag-parity.mjs [staged-dir]
//        EXPECTED_VERSION=0.1.0 node scripts/tag-parity.mjs [staged-dir]
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dir = resolve(process.argv[2] ?? join(root, "release", "agent-killcam"));
const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
const fail = (m) => { console.error(`tag-parity: FAIL ${m}`); process.exit(3); };

const ref = process.env.REF_NAME ?? "";
const expected = process.env.EXPECTED_VERSION ?? "";
if (ref) {
  if (ref !== `v${pkg.version}`)
    fail(`tag ${ref} != v${pkg.version} (staged package version)`);
} else if (expected) {
  if (expected !== pkg.version)
    fail(`EXPECTED_VERSION ${expected} != staged ${pkg.version}`);
} else {
  fail("no REF_NAME tag and no EXPECTED_VERSION: refusing to publish unversioned");
}
console.log(`tag-parity: PASS ${pkg.name}@${pkg.version}`);
