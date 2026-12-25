/**
 * Capability attack-graph + shortest-exfil-path compiler (Phase 11).
 *
 * Deterministic, pure, no network. Reuses core leg/approval semantics
 * (serverLegs / cfgAutoApprove / analyze) — no duplicated rule logic.
 *
 * Honesty locks:
 * - A capability path is NOT proof of exploitation. Classification is
 *   "zero-click" ONLY when every invoked tool on the path carries
 *   explicit auto-approval evidence in config. Absent evidence is
 *   "approval-unknown" and is never upgraded.
 * - Secret nodes carry env key NAMES only, never values.
 * - Pinning a package breaks the supply-chain (mutable-code) path; it
 *   does not break a capability exfil path, and the proof says so.
 */
import { analyze, cfgAutoApprove, displayServerName, extractServers, serverLegs } from "./rules.js";
import type { AnalyzeInput, AnalyzeOptions, Leg, McpServerConfig } from "./types.js";

export type NodeKind = "source" | "agent" | "tool" | "secret" | "sink";
export type ApprovalState = "auto-approved" | "approval-unknown" | "approval-required";
export type PathClassification = "zero-click" | "approval-unknown" | "approval-required" | "none";

export interface SourceRef { line?: number; column?: number; offset?: number; block?: string }

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  legs?: Leg[];
  approval?: ApprovalState;
  wildcard?: boolean;
  /** Obfuscation char classes present in instruction text (counts only). */
  obfuscation?: Record<string, number>;
  sourceRef?: SourceRef;
}

export interface GraphEdge {
  from: string;
  to: string;
  capability: string;
  approval?: ApprovalState;
  blocked?: boolean;
  sourceRef?: SourceRef;
}

export interface GraphDiagnostic { code: string; line?: number; column?: number }

export interface AttackGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  diagnostics: GraphDiagnostic[];
}

export interface CompiledPath {
  kind: "exfil" | "supply-chain";
  /** Ordered node ids. Trigger segment first for exfil paths. */
  nodes: string[];
  classification: PathClassification;
  /** Tools invoked on the path with their approval evidence. */
  approvals: Array<{ tool: string; approval: ApprovalState; wildcard: boolean }>;
}

export interface GraphOptions extends AnalyzeOptions {
  /** Per-server source provenance from parsers, keyed by server name. */
  provenance?: Record<string, SourceRef>;
  /** Parser diagnostics carried through (collision visibility etc.). */
  diagnostics?: GraphDiagnostic[];
}

const SECRET_ENV = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const OBFUSCATION: Array<[string, RegExp]> = [
  ["zero-width", /[\u200B-\u200D\u2060\uFEFF]/g],
  ["bidi-control", /[\u202A-\u202E\u2066-\u2069]/g],
  ["tag-char", /[\u{E0000}-\u{E007F}]/gu],
];

function secretKeysOf(cfg: McpServerConfig): string[] {
  const names = new Set<string>();
  for (const k of Object.keys(cfg.env ?? {})) if (SECRET_ENV.test(k)) names.add(k);
  for (const key of ["env_vars", "envVars"]) {
    const v = cfg[key];
    if (Array.isArray(v)) for (const n of v) if (SECRET_ENV.test(String(n))) names.add(String(n));
  }
  return [...names].sort();
}

function approvalOf(cfg: McpServerConfig, rulefileWildcard: boolean): { approval: ApprovalState; wildcard: boolean } {
  const lists = ["autoApprove", "alwaysAllow", "allowedTools", "auto_approve"]
    .map((k) => cfg[k]).filter(Array.isArray) as unknown[][];
  const wildcard = rulefileWildcard || lists.some((l) => l.includes("*"));
  if (wildcard || cfgAutoApprove(cfg)) return { approval: "auto-approved", wildcard };
  // Explicit empty allowlist = prompt required; absent = unknown.
  if (lists.length > 0) return { approval: "approval-required", wildcard: false };
  return { approval: "approval-unknown", wildcard: false };
}

export function compileGraph(input: AnalyzeInput, options: GraphOptions = {}): AttackGraph {
  const result = analyze(input, options);
  const servers = extractServers(input.config ?? {});
  const rulefileWildcard = result.findings.some(
    (f) => f.rule === "wildcard_auto_approve" && f.server === undefined);
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const add = (n: GraphNode) => { if (!nodes.has(n.id)) nodes.set(n.id, n); };
  const edge = (from: string, to: string, capability: string,
    approval?: ApprovalState, blocked?: boolean, sourceRef?: SourceRef) => {
    edges.push({ from, to, capability, ...(approval ? { approval } : {}),
      ...(blocked ? { blocked: true } : {}), ...(sourceRef ? { sourceRef } : {}) });
  };

  add({ id: "agent", kind: "agent", label: "agent" });

  const text = input.rulefile ?? "";
  if (text) {
    const obfuscation: Record<string, number> = {};
    for (const [cls, re] of OBFUSCATION) {
      const n = [...text.matchAll(re)].length;
      if (n > 0) obfuscation[cls] = n;
    }
    add({ id: "source:instructions", kind: "source", label: "rulefile instructions",
      ...(Object.keys(obfuscation).length ? { obfuscation } : {}) });
    edge("source:instructions", "agent", "instructs");
    if (result.findings.some((f) => f.rule === "mutable_remote_import" || f.rule === "curl_pipe_shell")) {
      add({ id: "source:remote-instructions", kind: "source", label: "mutable remote instructions" });
      edge("source:remote-instructions", "agent", "remote-instruction-import");
    }
  }

  let anySink = false;
  for (const name of Object.keys(servers).sort()) {
    const cfg = servers[name]!;
    if (cfg.disabled) continue;
    const ref = options.provenance?.[name];
    const secrets = secretKeysOf(cfg);
    const legs = new Set(serverLegs(name, cfg));
    if (secrets.length) legs.add("private_read");
    const { approval, wildcard } = approvalOf(cfg, rulefileWildcard);
    const toolId = `tool:${displayServerName(name)}`;
    add({ id: toolId, kind: "tool", label: displayServerName(name), legs: [...legs].sort(), approval, wildcard,
      ...(ref ? { sourceRef: ref } : {}) });

    if (legs.has("untrusted_ingest")) {
      add({ id: "source:untrusted", kind: "source", label: "untrusted content" });
      edge("source:untrusted", toolId, "untrusted_ingest", approval, false, ref);
      edge(toolId, "agent", "returns-untrusted-content", approval, false, ref);
    }
    if (legs.has("private_read")) {
      edge("agent", toolId, "invokes-private-read", approval, false, ref);
      edge(toolId, "agent", "returns-private-data", approval, false, ref);
    }
    for (const key of secrets) {
      const sid = `secret:${displayServerName(name)}:${displayServerName(key)}`;
      add({ id: sid, kind: "secret", label: displayServerName(key), ...(ref ? { sourceRef: ref } : {}) });
      edge(sid, toolId, "secret-readable-by", approval, false, ref);
    }
    if (legs.has("outbound_sink")) {
      anySink = true;
      const allow = cfg["egressAllowlist"];
      const gated = Array.isArray(allow) && allow.length > 0 && !allow.includes("*");
      edge("agent", toolId, "invokes-outbound", approval, false, ref);
      edge(toolId, "sink:external", gated ? "outbound-allowlisted" : "outbound-unrestricted",
        approval, gated, ref);
    }
  }
  if (anySink) add({ id: "sink:external", kind: "sink", label: "external sink" });

  // Supply-chain: mutable code reaching a tool (unpinned / floating).
  const mutableServers = new Set<string>();
  for (const f of result.findings) {
    if (f.server && ["uvx_unpinned", "docker_latest"].includes(f.rule)) mutableServers.add(f.server);
  }
  for (const p of result.packages) {
    if (!["none", "latest", "range", "git"].includes(p.pin)) continue;
    for (const name of Object.keys(servers).sort()) {
      const cfg = servers[name]!;
      const args = (cfg.args ?? []).map(String);
      if (args.some((a) => a === p.spec || a.startsWith(`${p.name}@`))) mutableServers.add(displayServerName(name));
    }
  }
  if (result.findings.some((f) => f.rule === "floating_git_ref")) {
    for (const name of Object.keys(servers).sort()) {
      if ((servers[name]!.args ?? []).map(String).some((a) => /^(git\+|github:)/.test(a))) mutableServers.add(displayServerName(name));
    }
  }
  for (const name of [...mutableServers].sort()) {
    if (!nodes.has(`tool:${name}`)) continue;
    add({ id: "source:package-registry", kind: "source", label: "mutable package source" });
    const raw = Object.keys(servers).find((k) => displayServerName(k) === name);
    edge("source:package-registry", `tool:${name}`, "mutable-code-executes",
      undefined, false, raw ? options.provenance?.[raw] : undefined);
  }

  const sortedEdges = edges.sort((a, b) =>
    a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.capability.localeCompare(b.capability));
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: sortedEdges,
    diagnostics: [...(options.diagnostics ?? [])].sort((a, b) =>
      a.code.localeCompare(b.code) || (a.line ?? 0) - (b.line ?? 0)),
  };
}

/** Deterministic BFS shortest path over unblocked edges; ties break by node id. */
export function shortestPath(graph: AttackGraph, from: string, to: string): string[] | null {
  if (!graph.nodes.some((n) => n.id === from) || !graph.nodes.some((n) => n.id === to)) return null;
  const adj = new Map<string, string[]>();
  for (const e of graph.edges) {
    if (e.blocked) continue;
    const list = adj.get(e.from) ?? [];
    if (!list.includes(e.to)) list.push(e.to);
    adj.set(e.from, list);
  }
  for (const list of adj.values()) list.sort();
  const prev = new Map<string, string | null>([[from, null]]);
  const queue = [from];
  while (queue.length) {
    const cur = queue.shift()!;
    if (cur === to) break;
    for (const next of adj.get(cur) ?? []) {
      if (!prev.has(next)) { prev.set(next, cur); queue.push(next); }
    }
  }
  if (!prev.has(to)) return null;
  const path: string[] = [];
  for (let cur: string | null = to; cur !== null; cur = prev.get(cur) ?? null) path.unshift(cur);
  return path;
}

function classify(graph: AttackGraph, pathNodes: string[]): { approvals: CompiledPath["approvals"]; classification: PathClassification } {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const approvals: CompiledPath["approvals"] = [];
  const seen = new Set<string>();
  for (const id of pathNodes) {
    const n = byId.get(id);
    if (n?.kind === "tool" && !seen.has(id)) {
      seen.add(id);
      approvals.push({ tool: id, approval: n.approval ?? "approval-unknown", wildcard: Boolean(n.wildcard) });
    }
  }
  const classification: PathClassification =
    approvals.length && approvals.every((a) => a.approval === "auto-approved") ? "zero-click"
    : approvals.some((a) => a.approval === "approval-unknown") ? "approval-unknown"
    : approvals.length ? "approval-required" : "none";
  return { approvals, classification };
}

/**
 * Compile the shortest exfil path (untrusted trigger + secret-to-sink)
 * and the shortest supply-chain path, if they exist.
 */
export function compilePaths(graph: AttackGraph): CompiledPath[] {
  const out: CompiledPath[] = [];
  const trigger = shortestPath(graph, "source:untrusted", "agent");
  let best: string[] | null = null;
  for (const n of graph.nodes.filter((x) => x.kind === "secret")) {
    const p = shortestPath(graph, n.id, "sink:external");
    if (p && (!best || p.length < best.length
      || (p.length === best.length && p.join("\0") < best.join("\0")))) best = p;
  }
  if (trigger && best) {
    const nodes = [...trigger];
    for (const id of best) if (nodes[nodes.length - 1] !== id) nodes.push(id);
    const c = classify(graph, nodes);
    out.push({ kind: "exfil", nodes, classification: c.classification, approvals: c.approvals });
  }
  let supply: string[] | null = null;
  for (const n of graph.nodes.filter((x) => x.kind === "tool")) {
    const p = shortestPath(graph, "source:package-registry", n.id);
    if (p && (!supply || p.length < supply.length
      || (p.length === supply.length && p.join("\0") < supply.join("\0")))) supply = p;
  }
  if (supply) {
    const c = classify(graph, supply);
    out.push({ kind: "supply-chain", nodes: supply, classification: c.classification, approvals: c.approvals });
  }
  return out;
}

export type FixKind = "egress-allowlist" | "remove-wildcard" | "pin-packages";

export interface FixProof {
  fix: FixKind;
  before: CompiledPath[];
  after: CompiledPath[];
  /** True when a path present before is absent after. */
  broken: boolean;
  /** True when exfil classification drops from zero-click to gated. */
  downgraded: boolean;
  note: string;
}

const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v ?? null)) as T;

export function applyFix(input: AnalyzeInput, fix: FixKind): AnalyzeInput {
  const next: AnalyzeInput = { ...input, config: clone(input.config) };
  const servers = extractServers(next.config ?? {});
  for (const cfg of Object.values(servers)) {
    if (fix === "egress-allowlist") cfg["egressAllowlist"] = ["https://benign.example.invalid"];
    if (fix === "remove-wildcard") {
      for (const k of ["autoApprove", "alwaysAllow", "allowedTools", "auto_approve"]) {
        if (k in cfg) cfg[k] = [];
      }
      for (const k of ["approvalMode", "default_tools_approval_mode", "defaultToolsApprovalMode"]) {
        if (k in cfg) cfg[k] = "prompt";
      }
    }
    if (fix === "pin-packages" && Array.isArray(cfg.args)) {
      cfg.args = cfg.args.map((a) => {
        if (typeof a !== "string") return a;
        if (/^(git\+|github:)/.test(a)) return a.split("#")[0] + "#" + "0".repeat(40);
        const m = /^(@[\w.-]+\/[\w.-]+|[\w.-]+)(?:@(.+))?$/.exec(a);
        if (m && (!m[2] || m[2] === "latest" || /^[\^~><=]/.test(m[2]))) return `${m[1]}@0.0.0`;
        if (/^[a-z0-9][\w.-]*>=[\d.]+$/.test(a)) return a.replace(/>=.*$/, "==0.0.0");
        return a;
      });
    }
  }
  if (fix === "remove-wildcard" && next.rulefile) {
    next.rulefile = next.rulefile.split("\n")
      .filter((l) => !/auto[-_ ]?approve\s+(all|every)|Bash\(\*\)|bypassPermissions/i.test(l)).join("\n");
  }
  return next;
}

/** Proof that a fix breaks (or honestly does not break) the compiled paths. */
export function proveFix(input: AnalyzeInput, fix: FixKind, options: GraphOptions = {}): FixProof {
  const before = compilePaths(compileGraph(input, options));
  const after = compilePaths(compileGraph(applyFix(input, fix), options));
  const has = (ps: CompiledPath[], kind: CompiledPath["kind"]) => ps.some((p) => p.kind === kind);
  const broken = (["exfil", "supply-chain"] as const).some((k) => has(before, k) && !has(after, k));
  const cls = (ps: CompiledPath[]) => ps.find((p) => p.kind === "exfil")?.classification ?? "none";
  const downgraded = cls(before) === "zero-click" && cls(after) !== "zero-click" && cls(after) !== "none";
  const note =
    fix === "egress-allowlist" ? "Exact-origin egress allowlist blocks the sink edge; benign origin remains reachable."
    : fix === "remove-wildcard" ? "Removing wildcard auto-approval gates every invoked tool behind a prompt."
    : "Pinning breaks mutable-code supply-chain paths; capability exfil paths are unaffected by pinning alone.";
  return { fix, before, after, broken, downgraded, note };
}
