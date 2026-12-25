#!/usr/bin/env node
// Composite-action runner: spawn the bundled CLI (no shell), translate
// JSON findings into GitHub annotations + step summary + outputs, and
// apply the fail-on threshold. Inputs arrive via env only.
import { spawnSync } from "node:child_process";
import { appendFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages/cli/bin/agent-killcam.js");

const paths = (process.env.INPUT_PATHS || ".")
  .split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
const failOn = (process.env.INPUT_FAIL_ON || "tier1").trim().toLowerCase();
const sarifFile = (process.env.INPUT_SARIF_FILE || "").trim();
const registryOnline = (process.env.INPUT_REGISTRY_ONLINE || "false").trim() === "true";
const offline = (process.env.INPUT_OFFLINE || "true").trim() !== "false";
if (registryOnline && offline) {
  console.error("::error::agent-killcam: registry-online=true conflicts with offline=true; set offline=false explicitly to allow network");
  process.exit(3);
}

if (!paths.length || !["tier0", "tier1", "tier2", "never"].includes(failOn)) {
  console.error("::error::agent-killcam: invalid paths or fail-on (tier0|tier1|tier2|never)");
  process.exit(3);
}

const esc = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => esc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

function runCli(args) {
  const r = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  return { code: r.status ?? 3, stdout: r.stdout || "", stderr: r.stderr || "" };
}

const base = ["scan", ...paths];
if (registryOnline) base.push("--registry-online");
const json = runCli([...base, "--json"]);
let report;
try { report = JSON.parse(json.stdout); } catch {
  console.error(`::error::agent-killcam: CLI produced no JSON (exit ${json.code}) ${esc(json.stderr.slice(0, 300))}`);
  process.exit(3);
}

let findings = 0, worst = 99, annotations = 0; // lower = worse; tier0=0 tier1=1 tier2=2
const rows = [];
for (const f of report.files || []) {
  for (const x of f.findings || []) {
    findings++;
    worst = Math.min(worst, x.tier);
    const level = x.tier <= 1 ? "error" : x.tier === 2 ? "warning" : "notice";
    if (annotations < 10) { // GitHub annotation cap per step; rest in summary
      console.log(`::${level} file=${escProp(f.path)},title=agent-killcam ${escProp(x.rule)}::${esc(x.evidence || x.rule)}`);
      annotations++;
    }
    if (rows.length < 200) rows.push(`| \`${String(f.path).replace(/`/g, "")}\` | tier${x.tier} | \`${x.rule}\` |`);
  }
}
if (report.complete === false) {
  console.log("::warning title=agent-killcam truncated::Scan was truncated; results are incomplete, never treat as clean.");
  worst = Math.min(worst, 2);
}

const worstTier = worst === 99 ? "clean" : `tier${worst}`;
const summary = [
  "## agent-killcam",
  "",
  `Worst tier: **${worstTier}** · findings: **${findings}** · complete: **${report.complete !== false}**`,
  "",
  ...(rows.length ? ["| File | Tier | Rule |", "|---|---|---|", ...rows] : ["No tier findings."]),
  ...(findings > rows.length ? [`_Summary truncated: showing ${rows.length} of ${findings} findings (annotations capped at 10)._`] : []),
  "",
  "Corpus context: Tier 1 zero-click 0/3,478 classified (+7 quarantined unverified), Tier 0 11/3,485, Tier 2 205/3,485 — popular-repo-biased sample, not an ecosystem rate.",
  "",
].join("\n");
const cappedSummary = Buffer.byteLength(summary) > 900000 ? summary.slice(0, 900000) + "\n_Truncated to GitHub summary cap._\n" : summary;
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, cappedSummary);
else console.log(cappedSummary);

if (process.env.GITHUB_OUTPUT) {
  appendFileSync(process.env.GITHUB_OUTPUT,
    `exit-code=${json.code}\nworst-tier=${worstTier}\nfindings=${findings}\n`);
}

let sarifFailed = false;
if (sarifFile) {
  const sarif = runCli([...base, "--sarif"]);
  if (!sarif.stdout.trim().startsWith("{")) { console.error("::error::agent-killcam: SARIF generation failed"); sarifFailed = true; }
  else writeFileSync(sarifFile, sarif.stdout);
}
const threshold = { tier0: 0, tier1: 1, tier2: 2, never: -1 }[failOn];
if (json.code === 3 || sarifFailed) process.exit(3);
process.exit(worst <= threshold ? 1 : 0);
