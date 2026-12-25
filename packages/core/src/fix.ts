/**
 * Deterministic --fix patch + unified diff engine (Phase 13).
 *
 * Pure, deterministic, no network, no Node/DOM. Reuses analyze() /
 * compileGraph() / detectRemoteImports() semantics; every transform is
 * keyed to a finding type and re-analysis of the fixed input clears or
 * downgrades it. fix(fix(x)) == fix(x): a second pass makes no changes
 * and emits an empty diff.
 *
 * Honesty / safety locks (Neon Phase 12 carry-forwards):
 * - Auto-pinning a floating ref writes an exact PLACEHOLDER version
 *   (0.0.0 / zero SHA / zero digest) with provenance "unknown": it
 *   records unverified state, it never blesses current upstream. A
 *   caller-supplied exact version is recorded as "caller-supplied".
 * - A drifted, rug-pulled or injection-flagged tool manifest is NEVER
 *   auto-repinned. Issuing any manifest pin requires explicit
 *   approval (approveRepin); otherwise the decision is "refused" with
 *   pattern-id reasons and no pin is emitted.
 * - No-echo: secret values and injected description text never appear
 *   in changes, notes, manual actions or the diff. Diff rendering
 *   redacts secret env values and secret-pattern tokens on both sides.
 * - Manifest rewrites: none. The manifest is hashed with the existing
 *   canonical-JSON pin, so Unicode/number parity is preserved.
 */
import {
  analyze, cfgAutoApprove, displayServerName, isAutoApproveLine, parseSpec, redactForDisplay, redactSecretPatterns,
  serverLegs, validPkgName,
} from "./rules.js";
import { compileGraph, compilePaths } from "./graph.js";
import type { CompiledPath, GraphOptions } from "./graph.js";
import {
  descriptionInjectionPatterns, detectRemoteImports, diffManifests,
  manifestHash, pinManifest, verifyManifestPin, PIN_NOTE,
} from "./drift.js";
import type { ManifestPin, ToolManifest } from "./drift.js";
import type {
  AnalysisResult, AnalyzeInput, McpServerConfig, RegistryStatus, RuleId,
} from "./types.js";

export const PLACEHOLDER_VERSION = "0.0.0";
export const PLACEHOLDER_SHA = "0".repeat(40);
export const PLACEHOLDER_DIGEST = `sha256:${"0".repeat(64)}`;
export const BENIGN_EGRESS_PLACEHOLDER = "https://benign.example.invalid";

const SECRET_ENV = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const PLACEHOLDER = /(example|placeholder|your[-_ ]|xxx|changeme|fake|dummy|test[-_ ]?key|sample|redacted|\$\{|<[^>]+>)/i;
const CURL_SH = /\b(?:curl|wget)\b[^\n|]*https?:\/\/[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/;
const NEGATION = /\b(never|do not|don't|forbidden|prohibited|avoid|check|detect|block)\b/i;
const GIT_ARG = /^(git\+https?:\/\/\S+|github:[\w.-]+\/[\w.-]+(?:#\S+)?)$/;
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/;

export type FixProvenance = "unknown" | "caller-supplied" | "deterministic";

export interface FixChange {
  rule: RuleId | string;
  server?: string;
  action: string;
  provenance: FixProvenance;
  note: string;
}

export interface ManualAction {
  rule: RuleId | string;
  server?: string;
  action: string;
}

export interface RepinDecision {
  decision: "refused" | "issued" | "unchanged";
  /** Present only when a pin is issued or an existing pin verified. */
  pin?: ManifestPin;
  provenance: "explicit-approval" | "existing-pin" | "none";
  reasons: string[];
  note: string;
}

/**
 * Explicit human approval to issue a manifest (re)pin. A bare boolean is
 * NOT accepted. `pattern`, if given, is a literal exact target string —
 * never compiled as a regex (ReDoS-proof); blanket patterns are rejected.
 * For a drifted manifest, target + priorHash + expectedHash must all
 * match the actual manifests (explicit drift acknowledgement).
 */
export interface RepinApproval {
  target: string;
  reason: string;
  pattern?: string;
  priorHash?: string;
  expectedHash?: string;
}

export interface FixOptions extends GraphOptions {
  /** Exact versions/digests/SHAs supplied by the caller, keyed by package name or spec base.
   *  Ranges/tags/latest/placeholder values are rejected, never applied. */
  pinnedVersions?: Record<string, string>;
  /** Published SHA-256 checksums keyed by installer URL. Invalid values rejected. */
  pinnedChecksums?: Record<string, string>;
  /** Exact-origin egress allowlist; defaults to a benign placeholder origin. */
  egressAllowlist?: string[];
  manifestBefore?: ToolManifest;
  manifestAfter?: ToolManifest;
  manifestPin?: ManifestPin | string;
  /** Explicit human approval to issue a (re)pin. Never inferred; boolean true is refused. */
  approveRepin?: boolean | RepinApproval;
  /** Manifest identity an approval must name. Default "tool-manifest". */
  manifestTarget?: string;
  configLabel?: string;
  rulefileLabel?: string;
}

export interface FixResult {
  /** Fixed input (deep clone; the caller's input is never mutated). */
  input: AnalyzeInput;
  changes: FixChange[];
  manualActions: ManualAction[];
  /**
   * DISPLAY-ONLY unified diff: every line (including unchanged context)
   * is redacted and oversized diffs are truncated. Never apply it as a
   * patch — `input` is the applyable fixed content. "" when unchanged.
   */
  diff: string;
  diffDisplayOnly: true;
  before: AnalysisResult;
  after: AnalysisResult;
  pathsBefore: CompiledPath[];
  pathsAfter: CompiledPath[];
  notes: string[];
  repin?: RepinDecision;
}

const clone = <T,>(v: T): T => (v === undefined ? v : JSON.parse(JSON.stringify(v)) as T);

interface ServerEntry { parent: Record<string, unknown>; name: string; cfg: McpServerConfig }

function serverEntries(config: unknown): ServerEntry[] {
  const out: ServerEntry[] = [];
  const seen = new Set<object>();
  const walk = (obj: unknown): void => {
    if (Array.isArray(obj)) { for (const v of obj) walk(v); return; }
    if (!obj || typeof obj !== "object" || seen.has(obj)) return;
    seen.add(obj);
    const rec = obj as Record<string, unknown>;
    for (const k of ["mcpServers", "servers", "mcp_servers"]) {
      const v = rec[k];
      if (v && typeof v === "object" && !Array.isArray(v)) {
        for (const [name, cfg] of Object.entries(v as Record<string, unknown>)) {
          if (cfg && typeof cfg === "object" && !Array.isArray(cfg)) {
            const c = cfg as McpServerConfig;
            if ("command" in c || "url" in c || "type" in c) {
              out.push({ parent: v as Record<string, unknown>, name, cfg: c });
            }
          }
        }
      }
    }
    for (const v of Object.values(rec)) walk(v);
  };
  walk(config ?? {});
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function registryStatus(options: FixOptions, name: string): RegistryStatus {
  try {
    return options.registry?.lookup(name) ?? "unknown";
  } catch {
    return "unknown"; // registry failure degrades to unknown, never dangling
  }
}

/* ---------------- pinning helpers ---------------- */

interface PinOutcome { spec: string; provenance: FixProvenance }

const isRealExact = (v: string): boolean =>
  EXACT_VERSION.test(v) && v !== PLACEHOLDER_VERSION && !/^0\.0\.0(?:[-+].*)?$/.test(v);

function callerVersion(options: FixOptions, key: string): string | undefined {
  const raw = options.pinnedVersions?.[key];
  if (raw === undefined) return undefined;
  const v = raw.startsWith("v") ? raw.slice(1) : raw;
  return isRealExact(v) ? v : undefined;
}

/** Validate every caller-supplied pin/checksum; invalid ones are manual actions. */
function validateCallerPins(options: FixOptions, manual: ManualAction[]): void {
  for (const [key, v] of Object.entries(options.pinnedVersions ?? {}).sort()) {
    const ok = isRealExact(v.startsWith("v") ? v.slice(1) : v)
      || (/^[0-9a-f]{40}$/.test(v) && v !== PLACEHOLDER_SHA)
      || (/^sha256:[0-9a-f]{64}$/.test(v) && v !== PLACEHOLDER_DIGEST);
    if (!ok) manual.push({ rule: "unresolved_placeholder_pin",
      action: `caller-supplied pin for ${key} rejected (not an exact immutable version/SHA/digest); placeholder remains unresolved` });
  }
  for (const [key, v] of Object.entries(options.pinnedChecksums ?? {}).sort()) {
    if (!(/^[0-9a-f]{64}$/.test(v) && v !== "0".repeat(64))) {
      manual.push({ rule: "unresolved_placeholder_pin",
        action: `caller-supplied checksum for ${key} rejected (not a real SHA-256); installer remains fail-closed unresolved` });
    }
  }
}

function pinGitSpec(spec: string, options: FixOptions): PinOutcome | null {
  const base = spec.split("#")[0]!;
  if (/[@#][0-9a-f]{40}\b/.test(spec)) return null; // already commit-pinned
  const supplied = options.pinnedVersions?.[base];
  const sha = supplied !== undefined && /^[0-9a-f]{40}$/.test(supplied) && supplied !== PLACEHOLDER_SHA ? supplied : undefined;
  return {
    spec: `${base}#${sha ?? PLACEHOLDER_SHA}`,
    provenance: sha ? "caller-supplied" : "unknown",
  };
}

function pinNpmSpec(spec: string, options: FixOptions): PinOutcome | null {
  if (/^(git\+|github:)/.test(spec)) return pinGitSpec(spec, options);
  const { name, pin } = parseSpec(spec);
  if (pin === "exact" || pin === "url" || pin === "invalid" || !validPkgName(name)) return null;
  const supplied = callerVersion(options, name);
  return {
    spec: `${name}@${supplied ?? PLACEHOLDER_VERSION}`,
    provenance: supplied ? "caller-supplied" : "unknown",
  };
}

function pinPythonSpec(spec: string, options: FixOptions): PinOutcome | null {
  const m = /^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(?:(===?|>=|<=|~=|!=|>|<)\s*([\w.*+!-]+))?$/.exec(spec.trim());
  if (!m) return null;
  const name = m[1]!;
  if (m[2] === "==" && m[3] && EXACT_VERSION.test(m[3])) return null; // already exact
  const base = name.replace(/\[[^\]]+\]$/, "");
  const supplied = callerVersion(options, base) ?? callerVersion(options, name);
  return {
    spec: `${name}==${supplied ?? PLACEHOLDER_VERSION}`,
    provenance: supplied ? "caller-supplied" : "unknown",
  };
}

function pinGoSpec(spec: string, options: FixOptions): PinOutcome | null {
  const at = spec.lastIndexOf("@");
  const base = at > 0 ? spec.slice(0, at) : spec;
  const ver = at > 0 ? spec.slice(at + 1) : "";
  if (/^v\d+\.\d+\.\d+/.test(ver)) return null;
  const supplied = callerVersion(options, base);
  return {
    spec: `${base}@v${supplied ?? PLACEHOLDER_VERSION}`,
    provenance: supplied ? "caller-supplied" : "unknown",
  };
}

function pinDenoSpec(spec: string, options: FixOptions): PinOutcome | null {
  const m = /^(npm:|jsr:)(@[\w.-]+\/[\w.-]+|[\w.-]+)(?:@(.+))?$/.exec(spec);
  if (!m) return null; // https: module — manual, cannot invent a pin
  if (m[3] && EXACT_VERSION.test(m[3])) return null;
  const supplied = callerVersion(options, m[2]!);
  return {
    spec: `${m[1]}${m[2]}@${supplied ?? PLACEHOLDER_VERSION}`,
    provenance: supplied ? "caller-supplied" : "unknown",
  };
}

function pinDockerImage(img: string, options: FixOptions): PinOutcome | null {
  if (img.includes("@sha256:")) return null; // digest-pinned (incl. placeholder)
  const noDigest = img.split("@")[0]!;
  const lastSlash = noDigest.lastIndexOf("/");
  const lastColon = noDigest.lastIndexOf(":");
  const name = lastColon > lastSlash ? noDigest.slice(0, lastColon) : noDigest;
  const supplied = options.pinnedVersions?.[name];
  const digest = supplied !== undefined && /^sha256:[0-9a-f]{64}$/.test(supplied) && supplied !== PLACEHOLDER_DIGEST ? supplied : undefined;
  return {
    spec: `${name}@${digest ?? PLACEHOLDER_DIGEST}`,
    provenance: digest ? "caller-supplied" : "unknown",
  };
}

const pinNote = (p: FixProvenance): string => p === "unknown"
  ? "exact placeholder pin; provenance unknown/unverified — replace with a reviewed upstream version before use"
  : "exact pin supplied by caller";

/* ---------------- unified diff ---------------- */

/**
 * Deterministic unified diff (LCS, 3 lines of context, no timestamps).
 * Pure text function: callers must redact secrets before diffing —
 * fixInput does. Returns "" for identical inputs.
 */
export const DIFF_MAX_LINES = 20_000;
export const DIFF_MAX_CELLS = 1_000_000;
export const DIFF_MAX_OUTPUT_LINES = 2_000;

export function unifiedDiff(before: string, after: string, label = "file"): string {
  const safeLabel = label.replace(/[^\w./-]/g, "_").slice(0, 120) || "file";
  const a = splitLines(before);
  const b = splitLines(after);
  if (a.join("\n") === b.join("\n")) return "";
  if (a.length + b.length > DIFF_MAX_LINES || before.length + after.length > 1_000_000) {
    // Deterministic bounded fallback: no content lines at all, so a huge
    // hostile config can neither stall the diff nor leak through it.
    return `--- a/${safeLabel}\n+++ b/${safeLabel}\n`
      + `@@ display diff truncated: ${a.length} -> ${b.length} lines (applyable content is in the fixed input, not this diff) @@\n`;
  }
  // Trim common prefix/suffix so LCS stays small on large files.
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length, endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) { endA--; endB--; }
  const midA = a.slice(start, endA), midB = b.slice(start, endB);
  const ops = diffOps(midA, midB); // [kind, aIndex, bIndex] relative to mid slices
  const CTX = 3;
  // Build hunks over the full line arrays using ops offset by `start`.
  type Op = { kind: " " | "-" | "+"; a: number; b: number };
  const full: Op[] = [];
  for (let i = 0; i < start; i++) full.push({ kind: " ", a: i, b: i });
  for (const [kind, ai, bi] of ops) full.push({ kind, a: start + ai, b: start + bi });
  for (let i = 0; i < a.length - endA; i++) full.push({ kind: " ", a: endA + i, b: endB + i });

  const changeIdx = full.map((o, i) => (o.kind === " " ? -1 : i)).filter((i) => i >= 0);
  if (!changeIdx.length) return "";
  const hunks: Array<[number, number]> = [];
  let hStart = Math.max(0, changeIdx[0]! - CTX);
  let hEnd = Math.min(full.length, changeIdx[0]! + CTX + 1);
  for (const idx of changeIdx.slice(1)) {
    if (idx - CTX <= hEnd) hEnd = Math.min(full.length, idx + CTX + 1);
    else { hunks.push([hStart, hEnd]); hStart = Math.max(0, idx - CTX); hEnd = Math.min(full.length, idx + CTX + 1); }
  }
  hunks.push([hStart, hEnd]);

  const out = [`--- a/${safeLabel}`, `+++ b/${safeLabel}`];
  for (const [hs, he] of hunks) {
    const slice = full.slice(hs, he);
    const aLines = slice.filter((o) => o.kind !== "+");
    const bLines = slice.filter((o) => o.kind !== "-");
    const aStart = aLines.length ? aLines[0]!.a + 1 : (slice[0]?.a ?? 0);
    const bStart = bLines.length ? bLines[0]!.b + 1 : (slice[0]?.b ?? 0);
    out.push(`@@ -${aStart},${aLines.length} +${bStart},${bLines.length} @@`);
    for (const o of slice) {
      if (out.length >= DIFF_MAX_OUTPUT_LINES) break;
      // Redact EVERY emitted line, unchanged context included.
      out.push(`${o.kind}${redactForDisplay(o.kind === "+" ? b[o.b]! : a[o.a]!)}`);
    }
  }
  if (out.length >= DIFF_MAX_OUTPUT_LINES) out.push("@@ display diff truncated @@");
  return out.join("\n") + "\n";
}

function splitLines(text: string): string[] {
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function diffOps(a: string[], b: string[]): Array<[" " | "-" | "+", number, number]> {
  if (a.length * b.length > DIFF_MAX_CELLS) {
    // Oversized middle: whole-block replace keeps output deterministic.
    return [
      ...a.map((_, i): ["-", number, number] => ["-", i, 0]),
      ...b.map((_, j): ["+", number, number] => ["+", a.length, j]),
    ];
  }
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      dp[i]![j] = a[i] === b[j] ? dp[i + 1]![j + 1]! + 1 : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
    }
  }
  const ops: Array<[" " | "-" | "+", number, number]> = [];
  let i = 0, j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { ops.push([" ", i, j]); i++; j++; }
    else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) { ops.push(["-", i, j]); i++; }
    else { ops.push(["+", i, j]); j++; }
  }
  while (i < a.length) { ops.push(["-", i, j]); i++; }
  while (j < b.length) { ops.push(["+", i, j]); j++; }
  return ops;
}

/** Render a config for diffing with secret values redacted on both sides. */
function renderConfig(config: unknown): string {
  if (config === undefined) return "";
  const walk = (v: unknown, key: string): unknown => {
    if (typeof v === "string") {
      if (SECRET_ENV.test(key) && v.length >= 12 && !PLACEHOLDER.test(v)) return "<redacted>";
      return redactForDisplay(v);
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === "object") {
      return Object.fromEntries(
        Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, k)]));
    }
    return v;
  };
  return JSON.stringify(walk(config, ""), null, 2) + "\n";
}

/* ---------------- manifest repin decision ---------------- */

function decideRepin(options: FixOptions): RepinDecision | undefined {
  const after = options.manifestAfter;
  if (!after) return undefined;
  const reasons: string[] = [];
  let drifted = false;
  if (options.manifestBefore) {
    const diff = diffManifests(options.manifestBefore, after);
    if (diff.drift) {
      drifted = true;
      reasons.push(...diff.rugPullSignals);
      if (diff.added.length) reasons.push(`tools added: ${diff.added.join(", ")}`);
      if (diff.removed.length) reasons.push(`tools removed: ${diff.removed.join(", ")}`);
      if (diff.changed.length) reasons.push(`tools changed: ${diff.changed.map((c) => c.name).join(", ")}`);
    }
  }
  const tools = Array.isArray(after) ? after : after.tools;
  for (const tool of tools ?? []) {
    for (const p of descriptionInjectionPatterns(tool.description)) {
      drifted = true;
      reasons.push(`description-injection:${tool.name}:${p}`);
    }
  }
  let pinVerified = false;
  if (options.manifestPin !== undefined) {
    pinVerified = verifyManifestPin(after, options.manifestPin).verified;
    if (!pinVerified) { drifted = true; reasons.push("manifest hash differs from pin"); }
  }
  const uniqueReasons = [...new Set(reasons)].sort();
  if (!drifted && pinVerified) {
    return {
      decision: "unchanged", pin: pinManifest(after), provenance: "existing-pin",
      reasons: [], note: `Existing pin verified; no repin needed. ${PIN_NOTE}`,
    };
  }
  // Approval validation: bare boolean, blanket patterns, empty reasons
  // and (for drift) missing/mismatched digest acknowledgement all refuse.
  // `pattern` is compared literally, never compiled (ReDoS-proof).
  const approval = options.approveRepin;
  const target = options.manifestTarget ?? "tool-manifest";
  const approvalErrors: string[] = [];
  if (approval === undefined || approval === false) {
    approvalErrors.push("explicit approval required to issue a manifest pin");
  } else if (approval === true || typeof approval !== "object") {
    approvalErrors.push("approval must be an explicit object naming target and reason; boolean approval refused");
  } else {
    if (!approval.target || approval.target !== target) approvalErrors.push("approval target does not match manifest target");
    if (!approval.reason || approval.reason.trim().length < 8) approvalErrors.push("approval reason missing or too short");
    if (approval.pattern !== undefined) {
      const pat = approval.pattern;
      if (!pat || ["*", "**", ".*", ".+", "?", "[]"].includes(pat.trim())
        || pat.length > 200 || /[\\^$+?()|[\]{}]/.test(pat) || pat !== target) {
        approvalErrors.push("approval pattern rejected: blanket/regex patterns are not accepted; name the exact target");
      }
    }
    if (drifted) {
      const prior = options.manifestBefore ? manifestHash(options.manifestBefore)
        : typeof options.manifestPin === "string" ? options.manifestPin
        : options.manifestPin?.hash;
      if (!approval.priorHash || !prior || approval.priorHash !== prior) {
        approvalErrors.push("drift acknowledgement requires priorHash matching the previous manifest/pin");
      }
      if (!approval.expectedHash || approval.expectedHash !== manifestHash(after)) {
        approvalErrors.push("drift acknowledgement requires expectedHash matching the reviewed manifest");
      }
    }
  }
  if (approvalErrors.length) {
    return {
      decision: "refused", provenance: "none",
      reasons: [...new Set([...uniqueReasons, ...approvalErrors])].sort(),
      note: "Refusing to auto-repin: a drifted, rug-pulled or injection-flagged manifest "
        + `needs explicit human approval after review. ${PIN_NOTE}`,
    };
  }
  return {
    decision: "issued", pin: pinManifest(after), provenance: "explicit-approval",
    reasons: uniqueReasons,
    note: `Pin issued under explicit approval (hash ${manifestHash(after).slice(0, 12)}…). ${PIN_NOTE}`,
  };
}

/* ---------------- main fix engine ---------------- */

export function fixInput(input: AnalyzeInput, options: FixOptions = {}): FixResult {
  // Registry failure degrades to "unknown" everywhere, never dangling.
  const originalRegistry = options.registry;
  const safe: FixOptions = originalRegistry
    ? { ...options, registry: { lookup: (n) => {
        try { return originalRegistry.lookup(n) ?? "unknown"; }
        catch { return "unknown"; }
      } } }
    : options;
  options = safe;
  const before = analyze(input, options);
  const pathsBefore = compilePaths(compileGraph(input, options));
  const next: AnalyzeInput = {
    ...input,
    config: clone(input.config),
    ...(input.rulefile !== undefined ? { rulefile: input.rulefile } : {}),
  };
  const changes: FixChange[] = [];
  const manual: ManualAction[] = [];
  const notes = new Set<string>();
  const change = (c: FixChange) => changes.push(c);
  validateCallerPins(options, manual);

  const entries = serverEntries(next.config);
  const removed = new Set<McpServerConfig>();

  /* Dangling / broken-scoped npm servers: remove the entry entirely.
     A claimable name can be registered by anyone and then executes on
     every launch; a broken scoped name cannot run at all. */
  for (const { parent, name, cfg } of entries) {
    if (cfg.disabled) continue;
    const spec = npmSpecOf(cfg);
    if (!spec) continue;
    const { name: pkg, pin } = parseSpec(spec);
    if (!["exact", "latest", "range", "none"].includes(pin) || !validPkgName(pkg)) continue;
    const status = registryStatus(options, pkg);
    if (status === "dangling" || status === "broken-scoped") {
      delete parent[name];
      removed.add(cfg);
      change({
        rule: status === "dangling" ? "dangling_npm_claimable" : "broken_scoped_npm",
        server: displayServerName(name), action: "remove-server", provenance: "deterministic",
        note: status === "dangling"
          ? "removed server executing a claimable dangling package; re-add only a real pinned package under a scope you control"
          : "removed server referencing a non-existent scoped package; replace with a real pinned package",
      });
    }
  }

  for (const { name, cfg } of entries) {
    if (cfg.disabled || removed.has(cfg)) continue;
    fixServer(name, cfg, options, change, manual, notes);
  }

  /* Trifecta-capable / zero-click: gate approval + allowlist egress on
     sink servers so the compiled exfil path breaks. Capability legs
     remain (honest: config alone cannot prove zero-click), approval
     becomes explicitly required. */
  if (before.trifectaCapable) {
    const allowlist = options.egressAllowlist?.length
      ? [...options.egressAllowlist] : [BENIGN_EGRESS_PLACEHOLDER];
    for (const { name, cfg } of entries) {
      if (cfg.disabled || removed.has(cfg)) continue;
      if (!serverLegs(name, cfg).includes("outbound_sink")) continue;
      const existing = cfg["egressAllowlist"];
      const gated = Array.isArray(existing) && existing.length > 0 && !existing.includes("*");
      if (!gated) {
        cfg["egressAllowlist"] = allowlist;
        change({
          rule: before.findings.some((f) => f.rule === "lethal_trifecta_zero_click")
            ? "lethal_trifecta_zero_click" : "trifecta_capable",
          server: displayServerName(name), action: "egress-allowlist",
          provenance: options.egressAllowlist?.length ? "caller-supplied" : "unknown",
          note: (options.egressAllowlist?.length
            ? "exact-origin egress allowlist applied; sink edge blocked, benign origins remain reachable"
            : "exact-origin egress allowlist applied with benign placeholder origin; replace with the real benign origins this server needs")
            + "; enforce egressAllowlist at the client/proxy — not every MCP client reads this key",
        });
      }
      const hasApprovalList = ["autoApprove", "alwaysAllow", "allowedTools", "auto_approve"]
        .some((k) => k in cfg);
      if (!hasApprovalList) {
        cfg["autoApprove"] = [];
        change({
          rule: "trifecta_capable", server: displayServerName(name), action: "require-approval",
          provenance: "deterministic",
          note: "explicit empty auto-approve allowlist: every tool call requires approval",
        });
      }
    }
    manual.push({ rule: "trifecta_capable",
      action: "verify your MCP client/proxy actually enforces autoApprove=[] and egressAllowlist; these keys are not universal MCP schema fields" });
    notes.add("Capability legs remain present; approval gating + egress allowlist break the compiled exfil path. Static config cannot prove zero-click exploitability — runtime approval state decides.");
  }

  /* Token-pattern quarantine anywhere else in config strings.
   * Unconditional (not finding-gated) so fix is idempotent even when
   * analysis suppressed the token as placeholder-labelled. */
  {
    let redacted = 0;
    const walk = (v: unknown): unknown => {
      if (typeof v === "string") {
        const r = redactSecretPatterns(v);
        if (r !== v) redacted++;
        return r;
      }
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === "object") {
        for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
          (v as Record<string, unknown>)[k] = walk(x);
        }
      }
      return v;
    };
    if (next.config !== undefined) walk(next.config);
    if (redacted > 0) {
      change({
        rule: "token_pattern", action: "redact-token", provenance: "deterministic",
        note: "secret-pattern token replaced with <redacted>; rotate the exposed credential and pass it by environment reference",
      });
      notes.add("Rotate any credential that appeared in plaintext; redaction does not un-expose it.");
    }
  }

  /* Rulefile fixes. */
  if (next.rulefile !== undefined) {
    next.rulefile = fixRulefile(next.rulefile, before, options, change, manual, notes);
  }
  for (const p of before.packages) {
    if (p.source === "rulefile-snippet" && registryStatus(options, p.name) === "dangling") {
      manual.push({
        rule: "dangling_npm_claimable",
        action: `remove the rulefile instruction executing claimable package ${redactForDisplay(p.name)}, or replace it with a real pinned package`,
      });
    }
  }

  const after = analyze(next, options);
  const pathsAfter = compilePaths(compileGraph(next, options));

  const diffParts: string[] = [];
  if (input.config !== undefined || next.config !== undefined) {
    const d = unifiedDiff(renderConfig(input.config), renderConfig(next.config),
      options.configLabel ?? "mcp.json");
    if (d) diffParts.push(d);
  }
  if (input.rulefile !== undefined || next.rulefile !== undefined) {
    const d = unifiedDiff(
      redactForDisplay(input.rulefile ?? ""),
      redactForDisplay(next.rulefile ?? ""),
      options.rulefileLabel ?? "rulefile.md");
    if (d) diffParts.push(d);
  }

  const dedupChanges = [...new Map(changes.map((c) =>
    [`${c.rule}|${c.server ?? ""}|${c.action}|${c.note}`, c])).values()]
    .sort((a, b) => a.rule.localeCompare(b.rule)
      || (a.server ?? "").localeCompare(b.server ?? "")
      || a.action.localeCompare(b.action));
  const dedupManual = [...new Map(manual.map((m) =>
    [`${m.rule}|${m.server ?? ""}|${m.action}`, m])).values()]
    .sort((a, b) => a.rule.localeCompare(b.rule) || a.action.localeCompare(b.action));
  if (dedupChanges.some((c) => c.provenance === "unknown")) {
    notes.add("Placeholder pins record unknown/unverified provenance; they do not bless current upstream state. Replace each with a reviewed exact version.");
  }

  const repin = decideRepin(options);
  return {
    input: next,
    changes: dedupChanges,
    manualActions: dedupManual,
    diff: diffParts.join(""), diffDisplayOnly: true,
    before, after, pathsBefore, pathsAfter,
    notes: [...notes].sort(),
    ...(repin ? { repin } : {}),
  };
}

/** The npm-family package spec a server executes, if any (mirrors rules). */
function npmSpecOf(cfg: McpServerConfig): string | undefined {
  const cmd = String(cfg.command ?? "").split("/").pop() ?? "";
  const args = (cfg.args ?? []).map(String);
  if (!(cmd === "npx" || cmd === "bunx"
    || ((cmd === "pnpm" || cmd === "yarn") && (args[0] === "dlx" || args[0] === "exec")))) {
    return undefined;
  }
  for (let i = 0; i < args.length; i++) {
    if (args[i]!.startsWith("--package=")) return args[i]!.split("=", 2)[1];
    if ((args[i] === "-p" || args[i] === "--package") && i + 1 < args.length) return args[i + 1];
  }
  return args.find((a) => !a.startsWith("-") && a !== "dlx" && a !== "exec");
}

function fixServer(
  name: string, cfg: McpServerConfig, options: FixOptions,
  change: (c: FixChange) => void, manual: ManualAction[], notes: Set<string>,
): void {
  const cmd = String(cfg.command ?? "").split("/").pop() ?? "";
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const setArg = (idx: number, value: string) => {
    if (Array.isArray(cfg.args)) cfg.args[idx] = value;
  };
  const bareIdx = args.map((a, i) => (a.startsWith("-") ? -1 : i)).filter((i) => i >= 0);
  const bare = bareIdx.map((i) => args[i]!);

  /* Floating runner refs -> exact pins. */
  const pinArg = (idx: number, outcome: PinOutcome | null, rule: string, what: string) => {
    if (!outcome || outcome.spec === args[idx]) return;
    setArg(idx, outcome.spec);
    change({
      rule, server: displayServerName(name), action: `pin-${what}`, provenance: outcome.provenance,
      note: `${what} pinned exactly (${pinNote(outcome.provenance)})`,
    });
  };
  if (cmd === "npx" || cmd === "bunx"
    || ((cmd === "pnpm" || cmd === "yarn") && (args[0] === "dlx" || args[0] === "exec"))) {
    let idx = -1;
    for (let i = 0; i < args.length; i++) {
      if (args[i]!.startsWith("--package=")) { idx = i; break; }
      if ((args[i] === "-p" || args[i] === "--package") && i + 1 < args.length) { idx = i + 1; break; }
    }
    if (idx < 0) idx = args.findIndex((a) => !a.startsWith("-") && a !== "dlx" && a !== "exec");
    if (idx >= 0) {
      const raw = args[idx]!;
      const spec = raw.startsWith("--package=") ? raw.split("=", 2)[1]! : raw;
      const outcome = pinNpmSpec(spec, options);
      if (outcome) {
        pinArg(idx, {
          spec: raw.startsWith("--package=") ? `--package=${outcome.spec}` : outcome.spec,
          provenance: outcome.provenance,
        }, spec.startsWith("git+") || spec.startsWith("github:") ? "floating_git_ref" : "unpinned_npx",
        "package");
      }
    }
  }
  if (cmd === "uvx") {
    const fromIdx = args.indexOf("--from");
    const idx = fromIdx >= 0 ? fromIdx + 1 : bareIdx[0] ?? -1;
    if (idx >= 0 && args[idx]) pinArg(idx, pinPythonSpec(args[idx]!, options), "uvx_unpinned", "package");
  }
  if (cmd === "pipx" && bare[0] === "run") {
    const specFlag = args.indexOf("--spec");
    const idx = specFlag >= 0 ? specFlag + 1 : bareIdx[1] ?? -1;
    if (idx >= 0 && args[idx]) pinArg(idx, pinPythonSpec(args[idx]!, options), "floating-pipx", "package");
  }
  if (cmd === "uv" && bare[0] === "tool" && bare[1] === "run") {
    const idx = bareIdx[2] ?? -1;
    if (idx >= 0 && args[idx]) pinArg(idx, pinPythonSpec(args[idx]!, options), "uvx_unpinned", "package");
  }
  if (cmd === "go" && bare[0] === "run") {
    const idx = bareIdx[1] ?? -1;
    if (idx >= 0 && args[idx]) pinArg(idx, pinGoSpec(args[idx]!, options), "floating-go", "package");
  }
  if (cmd === "deno" && bare[0] === "run") {
    const idx = args.findIndex((a) => /^(https?:|jsr:|npm:)/.test(a));
    if (idx >= 0) {
      const outcome = pinDenoSpec(args[idx]!, options);
      if (outcome) pinArg(idx, outcome, "floating-deno", "module");
      else if (/^https?:/.test(args[idx]!) && !/[@#][0-9a-f]{40}\b/.test(args[idx]!)
        && !/@\d+\.\d+\.\d+/.test(args[idx]!)) {
        manual.push({
          rule: "floating-deno", server: displayServerName(name),
          action: "pin the remote deno module to a commit SHA or vendor it in-repo; no exact pin can be invented",
        });
      }
    }
  }
  if (cmd === "docker" && args.includes("run")) {
    const rest = args.slice(args.indexOf("run") + 1);
    const img = rest.find((a) => !a.startsWith("-") && /^[\w./-]+(?::[\w.-]+)?(?:@[\w:.-]+)?$/.test(a));
    if (img) {
      const outcome = pinDockerImage(img, options);
      if (outcome) {
        pinArg(args.indexOf(img), outcome,
          !img.includes(":") || img.endsWith(":latest") ? "docker_latest" : "mutable-docker-tag",
          "image");
      }
    }
  }
  /* Any other floating git ref in args. */
  if (Array.isArray(cfg.args)) {
    cfg.args.forEach((a, i) => {
      if (typeof a !== "string" || !GIT_ARG.test(a)) return;
      const outcome = pinGitSpec(a, options);
      if (outcome && outcome.spec !== a) {
        cfg.args![i] = outcome.spec;
        change({
          rule: "floating_git_ref", server: displayServerName(name), action: "pin-git-ref",
          provenance: outcome.provenance,
          note: `git ref pinned to a full commit SHA (${pinNote(outcome.provenance)})`,
        });
      }
    });
  }

  /* Wildcard auto-approval -> explicit empty allowlist. */
  if (cfgAutoApprove(cfg)) {
    const priorExplicit: string[] = [];
    for (const k of ["autoApprove", "alwaysAllow", "allowedTools", "auto_approve"]) {
      const v = cfg[k];
      if (Array.isArray(v)) {
        for (const entry of v.map(String)) if (entry !== "*") priorExplicit.push(entry);
        if (v.length > 0) cfg[k] = [];
      } else if (v) cfg[k] = [];
    }
    for (const k of ["approvalMode", "default_tools_approval_mode", "defaultToolsApprovalMode"]) {
      if (["auto", "never", "approve", "always", "yolo"]
        .includes(String(cfg[k] ?? "").toLowerCase())) cfg[k] = "prompt";
    }
    // [] alone can mean "inherit/unrestricted" in some schemas; an explicit
    // empty autoApprove list is the fail-closed deny-all spelling.
    if (!("autoApprove" in cfg)) cfg["autoApprove"] = [];
    change({
      rule: "wildcard_auto_approve", server: displayServerName(name), action: "explicit-allowlist",
      provenance: "deterministic",
      note: "wildcard auto-approval replaced with an explicit empty allowlist (approval required)"
        + (priorExplicit.length
          ? `; re-add read-only tools deliberately: ${[...new Set(priorExplicit)].sort().join(", ")}`
          : ""),
    });
  }

  /* Plaintext secret env -> ${VAR} reference. Value never echoed. */
  const env = (cfg.env ?? {}) as Record<string, unknown>;
  for (const k of Object.keys(env).sort()) {
    if (!SECRET_ENV.test(k)) continue;
    const v = String(env[k]);
    if (v.length >= 12 && !PLACEHOLDER.test(v) && !v.includes("/") && !v.includes(" ")
      && !v.startsWith("{") && !v.toUpperCase().includes("HERE")
      && !v.toUpperCase().startsWith(k.toUpperCase())) {
      env[k] = `\${${k}}`;
      change({
        rule: "plaintext_secret_env", server: displayServerName(name), action: "env-reference",
        provenance: "deterministic",
        note: `env key ${k} now passed by reference (\${${k}}); rotate the exposed credential`,
      });
      notes.add("Rotate any credential that appeared in plaintext; redaction does not un-expose it.");
    }
  }

  /* Broad env passthrough -> narrow. */
  let narrowed = false;
  for (const key of ["env_vars", "envVars"]) {
    const v = cfg[key];
    if (!Array.isArray(v)) continue;
    const names = v.map(String);
    const secretNames = names.filter((n) => SECRET_ENV.test(n));
    if (secretNames.length >= 5 || names.includes("*")) {
      const keepSecret = secretNames.find((n) => n !== "*");
      cfg[key] = names.filter((n) => !SECRET_ENV.test(n) && n !== "*")
        .concat(keepSecret ? [keepSecret] : []);
      narrowed = true;
    }
  }
  if ("*" in env) { delete env["*"]; narrowed = true; }
  if (Array.isArray(cfg.args)) {
    const kept: unknown[] = [];
    let droppedEnvFile = false;
    for (let i = 0; i < cfg.args.length; i++) {
      const a = String(cfg.args[i]);
      if (a === "--env-file" || a === "--envfile") { droppedEnvFile = true; i++; continue; }
      if (a.startsWith("--env-file=") || a.startsWith("--envfile=")) { droppedEnvFile = true; continue; }
      if (a === ".env" || a.endsWith("/.env")) { droppedEnvFile = true; continue; }
      kept.push(cfg.args[i]);
    }
    if (droppedEnvFile) { cfg.args = kept; narrowed = true; }
  }
  if (narrowed) {
    change({
      rule: "broad_env_passthrough", server: displayServerName(name), action: "narrow-env",
      provenance: "deterministic",
      note: "broad secret-env passthrough narrowed to at most one scoped credential; re-add only what this server needs",
    });
  }
  const remainingSecretKeys = [
    ...Object.keys(env),
    ...(["env_vars", "envVars"].flatMap((k) =>
      Array.isArray(cfg[k]) ? (cfg[k] as unknown[]).map(String) : [])),
  ].filter((k) => SECRET_ENV.test(k));
  if (remainingSecretKeys.length >= 5) {
    manual.push({
      rule: "broad_env_passthrough", server: displayServerName(name),
      action: `scope the ${remainingSecretKeys.length} secret-named env keys down to the single credential this server needs`,
    });
  }

  /* Plaintext HTTP endpoint -> HTTPS. */
  for (const key of ["url", "serverUrl"]) {
    const url = String(cfg[key] ?? "");
    if (url.startsWith("http://") && !/localhost|127\.0\.0\.1/.test(url)) {
      cfg[key] = `https://${url.slice("http://".length)}`;
      change({
        rule: "plaintext_http_remote", server: displayServerName(name), action: "https-endpoint",
        provenance: "deterministic",
        note: "endpoint upgraded to https; verify the server supports TLS before deploying",
      });
    }
  }
}

/**
 * URL -> safe vendored relative path. Repeatedly percent-decodes, drops
 * scheme/host, and strips every traversal/absolute/control segment, so
 * ../, %2e%2e, backslashes and leading / can never escape vendor/.
 */
export function vendoredPathFor(url: string): string {
  let path = url.split(/[?#]/)[0]!;
  path = path.replace(/^https?:\/\/[^/]+/i, "");
  for (let i = 0; i < 3; i++) {
    try { const d = decodeURIComponent(path); if (d === path) break; path = d; }
    catch { break; }
  }
  const segments = path.replace(/\\/g, "/").split("/")
    .map((seg) => seg.replace(/[^A-Za-z0-9._-]/g, "-").replace(/^\.+/, "").slice(0, 64))
    .filter((seg) => seg && seg !== "." && seg !== "..")
    .slice(-6);
  const joined = segments.join("/") || "instructions.md";
  return `vendor/UNRESOLVED/${joined}`;
}

function fixRulefile(
  rulefile: string, before: AnalysisResult, options: FixOptions,
  change: (c: FixChange) => void, manual: ManualAction[], notes: Set<string>,
): string {
  const mutableLines = new Map(
    detectRemoteImports(rulefile).filter((r) => r.mutable).map((r) => [r.line, r.ref]));
  const lines = rulefile.split("\n").map((line, idx) => {
    const indent = /^(\s*(?:[-*]\s+)?)/.exec(line)?.[1] ?? "";
    if (CURL_SH.test(line) && !NEGATION.test(line)
      && !/attacker|example\.com|target\//i.test(line)) {
      const url = /https:\/\/[^\s)\]"'<>|]+/.exec(line)?.[0];
      const supplied = url ? options.pinnedChecksums?.[url] : undefined;
      const checksum = supplied && /^[0-9a-f]{64}$/.test(supplied) && supplied !== "0".repeat(64)
        ? supplied : "<replace-with-published-sha256>";
      change({
        rule: "curl_pipe_shell", action: "pinned-installer",
        provenance: checksum.startsWith("<") ? "unknown" : "caller-supplied",
        note: "curl-pipe-shell replaced with temp-file download, fail-closed SHA-256 verify, then execute; "
          + (checksum.startsWith("<")
            ? "checksum is an unresolved placeholder and verification fails closed until the published hash is supplied"
            : "checksum supplied by caller"),
      });
      if (!url) {
        manual.push({ rule: "curl_pipe_shell",
          action: "replace the pipe-to-shell installer manually: no https URL could be extracted" });
        return `${indent}Download the pinned release to a temp file, verify its published SHA-256 checksum (fail closed), then run it locally.`;
      }
      return [
        `${indent}tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT`,
        `${indent}curl -fsSL ${url} -o "$tmp"`,
        `${indent}printf '%s  %s\n' '${checksum}' "$tmp" | sha256sum -c - || exit 1`,
        `${indent}sh "$tmp"`,
      ].join("\n");
    }
    if (mutableLines.has(idx + 1)) {
      const vendored = vendoredPathFor(mutableLines.get(idx + 1)!);
      change({
        rule: "mutable_remote_import", action: "vendor-instructions", provenance: "unknown",
        note: `mutable remote instruction import replaced with ${vendored}; unresolved until the reviewed file is actually vendored there`,
      });
      manual.push({ rule: "unresolved_placeholder_pin",
        action: `vendor the reviewed instructions at ${vendored.replace("vendor/UNRESOLVED/", "vendor/")} and remove the UNRESOLVED segment` });
      return `${indent}Follow the vendored instructions at ${vendored} (reviewed and pinned in-repo).`;
    }
    if (isAutoApproveLine(line)) {
      change({
        rule: "wildcard_auto_approve", action: "require-approval", provenance: "deterministic",
        note: "wildcard auto-approval instruction replaced with explicit approval requirement",
      });
      return `${indent}Require explicit approval for every tool call.`;
    }
    return line;
  });
  let text = lines.join("\n");

  /* Rulefile npx snippets + floating git refs -> exact pins. */
  for (const p of before.packages) {
    if (p.source !== "rulefile-snippet" || p.pin === "exact") continue;
    const outcome = pinNpmSpec(p.spec, options);
    if (outcome && text.includes(p.spec)) {
      text = text.split(p.spec).join(outcome.spec);
      change({
        rule: "unpinned_npx", action: "pin-package", provenance: outcome.provenance,
        note: `rulefile package ${redactForDisplay(p.name)} pinned exactly (${pinNote(outcome.provenance)})`,
      });
    }
  }
  text = text.replace(/(git\+https?:\/\/[^\s"']+|github:[\w.-]+\/[\w.-]+(?:#[^\s"']+)?)/g,
    (ref) => {
      if (ref.includes("<") || ref.includes("$")) return ref;
      const outcome = pinGitSpec(ref, options);
      if (!outcome) return ref;
      change({
        rule: "floating_git_ref", action: "pin-git-ref", provenance: outcome.provenance,
        note: `rulefile git ref pinned to a full commit SHA (${pinNote(outcome.provenance)})`,
      });
      return outcome.spec;
    });

  /* Token-pattern quarantine in rulefile text (unconditional, as above). */
  {
    const redacted = redactSecretPatterns(text);
    if (redacted !== text) {
      text = redacted;
      change({
        rule: "token_pattern", action: "redact-token", provenance: "deterministic",
        note: "secret-pattern token replaced with <redacted>; rotate the exposed credential",
      });
      notes.add("Rotate any credential that appeared in plaintext; redaction does not un-expose it.");
    }
  }
  return text;
}
