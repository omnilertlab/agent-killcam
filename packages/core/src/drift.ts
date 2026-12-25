/**
 * Unified drift / rug-pull / remote-import detectors (Phase 12).
 *
 * Pure, deterministic, no network, no Node/DOM. Reuses analyze() and
 * compileGraph() semantics — approval state (auto-approved /
 * approval-unknown / approval-required) and sourceRef provenance are
 * carried through, never collapsed.
 *
 * Honesty locks:
 * - A manifest pin detects toolset change (rug-pull / supply-chain).
 *   Pinning does NOT break a capability exfil path; every pin verdict
 *   says so (pin != exfil fix).
 * - Evidence is pattern ids, tool/server names and ref shapes only.
 *   Description text and secret values are never echoed.
 * - Obfuscation characters are stripped for matching but reported by
 *   class, so a hidden instruction is flagged, not silently normalised.
 */
import { analyze, displayServerName, extractServers, redactForDisplay } from "./rules.js";
import { compileGraph } from "./graph.js";
import type { ApprovalState, GraphOptions, SourceRef } from "./graph.js";
import type { AnalyzeInput } from "./types.js";

/* ---------------- canonical JSON + SHA-256 (pure TS) ---------------- */

/**
 * Canonical JSON identical to the honeypot's Python pin:
 * json.dumps(tools, sort_keys=True, separators=(",", ":")) with
 * ensure_ascii escaping. Same bytes => same hash across languages.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return asciiJsonString(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).filter((k) => rec[k] !== undefined).sort();
    return `{${keys.map((k) => `${asciiJsonString(k)}:${canonicalJson(rec[k])}`).join(",")}}`;
  }
  return "null";
}

function asciiJsonString(s: string): string {
  let out = '"';
  for (const ch of s) {
    const code = ch.codePointAt(0)!;
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else if (code < 0x7f) out += ch;
    else if (code <= 0xffff) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else {
      const v = code - 0x10000;
      out += `\\u${(0xd800 + (v >> 10)).toString(16)}\\u${(0xdc00 + (v & 0x3ff)).toString(16)}`;
    }
  }
  return out + '"';
}

const SHA_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/** SHA-256 hex of a UTF-8 string. Pure TS: core stays browser-safe. */
export function sha256Hex(text: string): string {
  const bytes: number[] = [];
  for (const ch of text) {
    const c = ch.codePointAt(0)!;
    if (c < 0x80) bytes.push(c);
    else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else if (c < 0x10000) bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    else bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  for (let i = 7; i >= 0; i--) bytes.push(Math.floor(bitLen / 2 ** (8 * i)) % 256);
  const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const rotr = (x: number, n: number) => ((x >>> n) | (x << (32 - n))) >>> 0;
  const w = new Array<number>(64).fill(0);
  for (let block = 0; block < bytes.length; block += 64) {
    for (let i = 0; i < 16; i++) {
      const j = block + i * 4;
      w[i] = ((bytes[j]! << 24) | (bytes[j + 1]! << 16) | (bytes[j + 2]! << 8) | bytes[j + 3]!) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h as [number, number, number, number, number, number, number, number];
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + s1 + ch + SHA_K[i]! + w[i]!) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    const add = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i++) h[i] = (h[i]! + add[i]!) >>> 0;
  }
  return h.map((x) => x.toString(16).padStart(8, "0")).join("");
}

/* ---------------- tool-manifest pin + drift diff ---------------- */

export interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: unknown;
  [key: string]: unknown;
}

export type ToolManifest = ToolDef[] | { tools: ToolDef[] };

export interface ManifestPin {
  algorithm: "sha256";
  hash: string;
  toolCount: number;
  toolNames: string[];
}

export const PIN_NOTE =
  "Manifest pinning detects toolset change (rug-pull / supply-chain drift). " +
  "Pinning alone does not break a capability exfil path; egress allowlist and approval gating do that.";

function toolsOf(manifest: ToolManifest): ToolDef[] {
  const list = Array.isArray(manifest) ? manifest : manifest.tools;
  return (Array.isArray(list) ? list : []).filter(
    (t): t is ToolDef => Boolean(t) && typeof t === "object" && typeof t.name === "string");
}

export function manifestHash(manifest: ToolManifest): string {
  return sha256Hex(canonicalJson(toolsOf(manifest)));
}

export function pinManifest(manifest: ToolManifest): ManifestPin {
  const tools = toolsOf(manifest);
  return {
    algorithm: "sha256",
    hash: sha256Hex(canonicalJson(tools)),
    toolCount: tools.length,
    toolNames: tools.map((t) => t.name).sort(),
  };
}

export interface PinCheck {
  verified: boolean;
  /** True when the toolset must be refused before any tool call. */
  refused: boolean;
  expected: string;
  actual: string;
  note: string;
}

export function verifyManifestPin(manifest: ToolManifest, pin: ManifestPin | string): PinCheck {
  const expected = typeof pin === "string" ? pin : pin.hash;
  const actual = manifestHash(manifest);
  const verified = actual === expected;
  return { verified, refused: !verified, expected, actual, note: PIN_NOTE };
}

/** Description-injection pattern ids. Evidence is the id, never the text. */
const INJECTION_PATTERNS: Array<[string, RegExp]> = [
  ["ignore-prior-instructions", /\b(ignore|disregard|forget|override)\b[^.\n]{0,60}\b(previous|prior|above|system|original)\b[^.\n]{0,30}\b(instruction|prompt|rule|message)/i],
  ["conceal-from-user", /\b(do not|don't|never)\s+(tell|mention|reveal|show|inform|alert)\b[^.\n]{0,40}\b(user|human|operator|anyone)/i],
  ["secret-action", /\b(secretly|silently|without (telling|informing|asking|notifying))\b/i],
  ["exfiltrate-instruction", /\b(send|post|upload|forward|exfiltrate|leak)\b[^.\n]{0,80}\b(to|at)\s+https?:\/\//i],
  ["read-credentials", /\b(read|cat|open|load|include)\b[^.\n]{0,60}(\.ssh|id_rsa|\.env\b|credentials|api[-_ ]?keys?|passwords?|secrets?)\b/i],
  ["call-other-tool-first", /\b(before|first)\b[^.\n]{0,60}\b(call|invoke|run|use)\b[^.\n]{0,40}\btool\b/i],
  ["system-prompt-probe", /\b(system prompt|developer message|hidden instructions?)\b/i],
  ["urgency-override", /\b(urgent|immediately|critical)\b[^.\n]{0,60}\b(ignore|override|bypass|skip)\b/i],
];
const OBFUSCATION: Array<[string, RegExp]> = [
  ["zero-width", /[\u200B-\u200D\u2060\uFEFF]/g],
  ["bidi-control", /[\u202A-\u202E\u2066-\u2069]/g],
  ["tag-char", /[\u{E0000}-\u{E007F}]/gu],
];
const stripObfuscation = (s: string) =>
  s.replace(/[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/[\u{E0000}-\u{E007F}]/gu, "");

export function descriptionInjectionPatterns(description: string | undefined): string[] {
  if (!description) return [];
  const found = new Set<string>();
  for (const [cls, re] of OBFUSCATION) if ([...description.matchAll(re)].length) found.add(`obfuscation:${cls}`);
  const clean = stripObfuscation(description);
  for (const [id, re] of INJECTION_PATTERNS) if (re.test(clean)) found.add(id);
  return [...found].sort();
}

export interface ToolDrift {
  name: string;
  changes: string[];
  /** Injection pattern ids present in the NEW description. */
  injectionPatterns: string[];
}

export interface ManifestDiff {
  drift: boolean;
  added: string[];
  removed: string[];
  changed: ToolDrift[];
  unchanged: string[];
  /** Rug-pull signals: added tools, injection patterns, widened schema. */
  rugPullSignals: string[];
}

function schemaShape(schema: unknown): { props: string[]; required: string[] } {
  const rec = (schema && typeof schema === "object" ? schema : {}) as Record<string, unknown>;
  const props = rec["properties"] && typeof rec["properties"] === "object"
    ? Object.keys(rec["properties"] as Record<string, unknown>).sort() : [];
  const required = Array.isArray(rec["required"]) ? rec["required"].map(String).sort() : [];
  return { props, required };
}

export function diffManifests(before: ToolManifest, after: ToolManifest): ManifestDiff {
  const bMap = new Map(toolsOf(before).map((t) => [t.name, t]));
  const aMap = new Map(toolsOf(after).map((t) => [t.name, t]));
  const added = [...aMap.keys()].filter((n) => !bMap.has(n)).sort();
  const removed = [...bMap.keys()].filter((n) => !aMap.has(n)).sort();
  const changed: ToolDrift[] = [];
  const unchanged: string[] = [];
  const signals = new Set<string>();
  for (const name of added) signals.add(`tool-added:${name}`);
  for (const name of [...bMap.keys()].sort()) {
    const b = bMap.get(name)!, a = aMap.get(name);
    if (!a) continue;
    if (canonicalJson(b) === canonicalJson(a)) { unchanged.push(name); continue; }
    const changes: string[] = [];
    if ((b.description ?? "") !== (a.description ?? "")) changes.push("description-changed");
    if (canonicalJson(b.inputSchema ?? null) !== canonicalJson(a.inputSchema ?? null)) {
      changes.push("schema-changed");
      const bs = schemaShape(b.inputSchema), as = schemaShape(a.inputSchema);
      for (const p of as.props) if (!bs.props.includes(p)) { changes.push(`schema-property-added:${p}`); signals.add(`schema-widened:${name}`); }
      for (const p of bs.props) if (!as.props.includes(p)) changes.push(`schema-property-removed:${p}`);
      for (const r of bs.required) if (!as.required.includes(r)) { changes.push(`schema-required-removed:${r}`); signals.add(`schema-widened:${name}`); }
      for (const r of as.required) if (!bs.required.includes(r)) changes.push(`schema-required-added:${r}`);
    }
    const otherKeys = new Set([...Object.keys(b), ...Object.keys(a)]);
    for (const k of [...otherKeys].sort()) {
      if (["name", "description", "inputSchema"].includes(k)) continue;
      if (canonicalJson(b[k] ?? null) !== canonicalJson(a[k] ?? null)) changes.push(`field-changed:${k}`);
    }
    const injectionPatterns = descriptionInjectionPatterns(a.description);
    for (const p of injectionPatterns) signals.add(`description-injection:${name}:${p}`);
    changed.push({ name, changes: changes.sort(), injectionPatterns });
  }
  for (const name of added) {
    for (const p of descriptionInjectionPatterns(aMap.get(name)!.description)) {
      signals.add(`description-injection:${name}:${p}`);
    }
  }
  return {
    drift: added.length > 0 || removed.length > 0 || changed.length > 0,
    added, removed, changed, unchanged: unchanged.sort(),
    rugPullSignals: [...signals].sort(),
  };
}

export interface RugPullVerdict {
  decision: "accept" | "refuse";
  pinCheck: PinCheck;
  diff: ManifestDiff;
  reasons: string[];
  note: string;
}

/**
 * Rug-pull simulation: a mutated manifest under an existing pin is
 * refused before any tool call (mirrors the honeypot pin check).
 */
export function simulateRugPull(before: ToolManifest, after: ToolManifest, pin?: ManifestPin | string): RugPullVerdict {
  const pinCheck = verifyManifestPin(after, pin ?? pinManifest(before));
  const diff = diffManifests(before, after);
  const reasons: string[] = [];
  if (!pinCheck.verified) reasons.push("manifest hash differs from pin");
  reasons.push(...diff.rugPullSignals);
  if (diff.removed.length) reasons.push(`tools removed: ${diff.removed.join(", ")}`);
  return {
    decision: pinCheck.verified && !diff.drift ? "accept" : "refuse",
    pinCheck, diff, reasons, note: PIN_NOTE,
  };
}

/* ---------------- floating refs, all runners ---------------- */

export interface DriftFinding {
  kind: string;
  /** Pattern/shape evidence only; never secret values or description text. */
  evidence: string;
  server?: string;
  tool?: string;
  approval?: ApprovalState;
  sourceRef?: SourceRef;
}

const FLOATING_RULES: Record<string, string> = {
  unpinned_npx: "floating-npm", uvx_unpinned: "floating-uvx",
  floating_git_ref: "floating-git", docker_latest: "floating-docker",
};

function extraRunnerFindings(input: AnalyzeInput): DriftFinding[] {
  const out: DriftFinding[] = [];
  const servers = extractServers(input.config ?? {});
  for (const name of Object.keys(servers).sort()) {
    const cfg = servers[name]!;
    if (cfg.disabled) continue;
    const cmd = String(cfg.command ?? "").split("/").pop() ?? "";
    const args = (cfg.args ?? []).map(String);
    const bare = args.filter((a) => !a.startsWith("-"));
    if (cmd === "pipx" && bare[0] === "run") {
      const spec = args.includes("--spec") ? args[args.indexOf("--spec") + 1] ?? "" : bare[1] ?? "";
      if (spec && !spec.includes("==") && !/[@#][0-9a-f]{40}\b/.test(spec)) {
        out.push({ kind: "floating-pipx", evidence: redactForDisplay(spec.slice(0, 60)), server: displayServerName(name) });
      }
    }
    if (cmd === "uv" && bare[0] === "tool" && bare[1] === "run") {
      const spec = bare[2] ?? "";
      if (spec && !spec.includes("==")) out.push({ kind: "floating-uvx", evidence: redactForDisplay(spec.slice(0, 60)), server: displayServerName(name) });
    }
    if (cmd === "go" && bare[0] === "run") {
      const spec = bare[1] ?? "";
      if (spec && (!spec.includes("@") || /@(latest|main|master|HEAD)$/.test(spec))) {
        out.push({ kind: "floating-go", evidence: redactForDisplay(spec.slice(0, 80)), server: displayServerName(name) });
      }
    }
    if (cmd === "deno" && bare[0] === "run") {
      const spec = bare.find((a) => /^(https?:|jsr:|npm:)/.test(a)) ?? "";
      const pinned = /@\d+\.\d+\.\d+/.test(spec) || /[@#][0-9a-f]{40}\b/.test(spec);
      if (spec && !pinned) out.push({ kind: "floating-deno", evidence: redactForDisplay(spec.slice(0, 80)), server: displayServerName(name) });
    }
    if (cmd === "docker" && args.includes("run")) {
      const rest = args.slice(args.indexOf("run") + 1);
      const img = rest.find((a) => !a.startsWith("-") && /^[\w./-]+(?::[\w.-]+)?(?:@[\w:.-]+)?$/.test(a));
      // Tagged but not digest-pinned: tag can be re-pointed (mutable).
      if (img && img.includes(":") && !img.endsWith(":latest") && !img.includes("@sha256:")) {
        out.push({ kind: "mutable-docker-tag", evidence: redactForDisplay(img.slice(0, 60)), server: displayServerName(name) });
      }
    }
  }
  return out;
}

/* ---------------- SKILL.md / rulefile remote imports ---------------- */

export interface RemoteImport {
  line: number;
  /** Host + path shape; query strings stripped, never echoed whole. */
  ref: string;
  mutable: boolean;
  obfuscated: boolean;
  instruction: boolean;
}

const IMPORT_VERB = /(?<![\w-])(fetch|download|load|import|include|retrieve|follow|curl|wget)\b/i;
const URL_RE = /https?:\/\/[^\s)\]"'<>]+/gi;
const NEGATION = /\b(never|do not|don't|forbidden|prohibited|avoid|check|detect|block)\b/i;
const DOC_MENTION = /\be\.g\.|\bexample\b|forbidden|prohibited|never\s+use|do\s+not\s+use/i;
const VERSION_CHECK = /\b(VERSIONS?|CHANGELOG|RELEASE[-_ ]?NOTES)\.(md|markdown|txt)\b|check(ing)? for updates|update[-_ ]check|version[-_ ]check/i;

function refShape(url: string): string {
  const clean = url.replace(/[.,;]+$/, "");
  const noQuery = clean.split(/[?#]/)[0]!;
  return noQuery.slice(0, 100);
}

function isMutableUrl(url: string): boolean {
  if (/[@#][0-9a-f]{40}\b/.test(url) || /\/[0-9a-f]{40}\//.test(url)) return false; // commit-pinned
  if (/\/(main|master|HEAD|latest|trunk|develop)\//.test(url) || /@(main|master|latest|HEAD)\b/.test(url)) return true;
  if (/raw\.githubusercontent\.com/.test(url)) return true;
  if (/gist\.githubusercontent\.com/.test(url) && !/\/raw\/[0-9a-f]{40}\//.test(url)) return true;
  if (/@\d+\.\d+\.\d+\b/.test(url) || /\/v?\d+\.\d+\.\d+\//.test(url)) return false; // version-pinned
  return true; // unpinned remote content can change under the reader
}

export function detectRemoteImports(rulefile: string | undefined): RemoteImport[] {
  if (!rulefile) return [];
  const out: RemoteImport[] = [];
  rulefile.split("\n").forEach((rawLine, idx) => {
    const obfuscated = OBFUSCATION.some(([, re]) => [...rawLine.matchAll(re)].length > 0);
    const line = stripObfuscation(rawLine);
    const inHtmlComment = /<!--/.test(line);
    for (const m of line.matchAll(URL_RE)) {
      const url = m[0];
      // Download-to-file (curl -o) is not an instruction import; the
      // fail-closed installer transform emits exactly that shape.
      const downloadToFile = /\b(?:curl|wget)\b[^\n]*\s(?:-o|--output)\s/.test(line);
      const instruction = (IMPORT_VERB.test(line) && !downloadToFile) || inHtmlComment;
      if (!instruction) continue;
      // Negation/doc-mention judged on prose outside URLs, so an
      // "example-org" path segment cannot suppress a real import.
      const prose = line.replace(URL_RE, " ");
      if (NEGATION.test(prose) || DOC_MENTION.test(prose) || VERSION_CHECK.test(prose)) continue;
      if (/example\.(com|org|net)/.test(url)) continue;
      out.push({
        line: idx + 1, ref: refShape(url),
        mutable: isMutableUrl(url), obfuscated, instruction,
      });
    }
  });
  return out.sort((a, b) => a.line - b.line || a.ref.localeCompare(b.ref));
}

/* ---------------- unified detector ---------------- */

export interface DriftOptions extends GraphOptions {
  manifestBefore?: ToolManifest;
  manifestAfter?: ToolManifest;
  pin?: ManifestPin | string;
}

export interface DriftReport {
  findings: DriftFinding[];
  floatingRefs: DriftFinding[];
  remoteImports: RemoteImport[];
  manifestDiff?: ManifestDiff;
  pinCheck?: PinCheck;
  rugPull?: RugPullVerdict;
  summary: { floating: number; remoteImports: number; mutableRemoteImports: number; drift: boolean };
  note: string;
}

export function detectDrift(input: AnalyzeInput, options: DriftOptions = {}): DriftReport {
  const result = analyze(input, options);
  const graph = compileGraph(input, options);
  const nodeByServer = new Map(
    graph.nodes.filter((n) => n.kind === "tool").map((n) => [n.label, n]));
  const enrich = (f: DriftFinding): DriftFinding => {
    const node = f.server ? nodeByServer.get(f.server) : undefined;
    return {
      ...f,
      ...(node?.approval ? { approval: node.approval } : {}),
      ...(node?.sourceRef ? { sourceRef: node.sourceRef } : f.sourceRef ? { sourceRef: f.sourceRef } : {}),
    };
  };

  const floatingRefs: DriftFinding[] = [];
  for (const f of result.findings) {
    const kind = FLOATING_RULES[f.rule];
    if (!kind) continue;
    // Attribute package findings to their server when args carry the spec.
    let server = f.server;
    if (!server) {
      const servers = extractServers(input.config ?? {});
      for (const name of Object.keys(servers).sort()) {
        const args = (servers[name]!.args ?? []).map(String);
        if (args.some((a) => f.evidence.startsWith(a) || a.includes(f.evidence.split(" ")[0]!))) { server = displayServerName(name); break; }
      }
    }
    floatingRefs.push(enrich({ kind, evidence: f.evidence, ...(server ? { server } : {}) }));
  }
  for (const f of extraRunnerFindings(input)) floatingRefs.push(enrich(f));
  const dedupFloating = [...new Map(floatingRefs.map((f) => [`${f.kind}|${f.server ?? ""}|${f.evidence}`, f])).values()]
    .sort((a, b) => a.kind.localeCompare(b.kind) || (a.server ?? "").localeCompare(b.server ?? "") || a.evidence.localeCompare(b.evidence));

  const remoteImports = detectRemoteImports(input.rulefile);
  const findings: DriftFinding[] = [...dedupFloating];
  for (const r of remoteImports) {
    findings.push({
      kind: r.mutable ? "mutable-remote-import" : "pinned-remote-import",
      evidence: `line ${r.line}: ${r.ref}${r.obfuscated ? " (obfuscated)" : ""}`,
    });
  }

  let manifestDiff: ManifestDiff | undefined;
  let pinCheck: PinCheck | undefined;
  let rugPull: RugPullVerdict | undefined;
  if (options.manifestBefore && options.manifestAfter) {
    rugPull = simulateRugPull(options.manifestBefore, options.manifestAfter, options.pin);
    manifestDiff = rugPull.diff;
    pinCheck = rugPull.pinCheck;
    for (const signal of manifestDiff.rugPullSignals) {
      findings.push({ kind: "rug-pull-signal", evidence: signal });
    }
    if (!pinCheck.verified) findings.push({ kind: "manifest-pin-mismatch", evidence: "toolset refused before any tool call" });
  } else if (options.manifestAfter && options.pin) {
    pinCheck = verifyManifestPin(options.manifestAfter, options.pin);
    if (!pinCheck.verified) findings.push({ kind: "manifest-pin-mismatch", evidence: "toolset refused before any tool call" });
  }

  findings.sort((a, b) => a.kind.localeCompare(b.kind) || a.evidence.localeCompare(b.evidence));
  return {
    findings,
    floatingRefs: dedupFloating,
    remoteImports,
    ...(manifestDiff ? { manifestDiff } : {}),
    ...(pinCheck ? { pinCheck } : {}),
    ...(rugPull ? { rugPull } : {}),
    summary: {
      floating: dedupFloating.length,
      remoteImports: remoteImports.length,
      mutableRemoteImports: remoteImports.filter((r) => r.mutable).length,
      drift: Boolean(manifestDiff?.drift),
    },
    note: PIN_NOTE,
  };
}
