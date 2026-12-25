/**
 * Rule engine ported exactly from the Phase 4 analyzer (research/analyze.py)
 * and fixture round-trip (research/phase5/roundtrip.py), including the
 * precision fixes: local-bin runners are not drift, broad-env needs >=5
 * secret-named keys / "*" / env-file, version-check fetches are not mutable
 * imports, wildcard needs an actual live setting (not a doc mention), and
 * trifecta legs come from server identity only (name + command/package
 * basename), never generic args. Trifecta-capable with unknown approval is
 * reported as such, never as Tier 1.
 */
import type {
  AnalysisResult, AnalyzeInput, AnalyzeOptions, AsyncRegistryLookup,
  Finding, Leg, McpServerConfig, PackageRef, RegistryStatus, Tier,
} from "./types.js";

const SECRET_PATTERNS: Array<[string, RegExp]> = [
  ["openai-anthropic-key", /\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b/],
  ["github-token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/],
  ["aws-access-key", /\bAKIA[0-9A-Z]{16}\b/],
  ["slack-token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ["google-api-key", /\bAIza[0-9A-Za-z_-]{30,}\b/],
  ["private-key", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/],
  ["gitlab-token", /\bglpat-[A-Za-z0-9_-]{20,}\b/],
  ["jwt", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
];
const PLACEHOLDER = /(example|placeholder|your[-_ ]|xxx|changeme|fake|dummy|test[-_ ]?key|sample|redacted|\$\{|<[^>]+>)/i;
const SECRET_ENV = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const AUTO_LINE_RES = [
  /allowed[-_ ]?tools[^\n]*Bash\(\*\)|^\s*-?\s*Bash\(\*\)\s*$/i,
  /--permission-mode[= ]bypassPermissions\b/,
  /^\s*["']?permissionMode["']?\s*[:=]\s*["']bypassPermissions["']/,
  /auto[-_ ]?approve\s+(all|every)|approve\s+all\s+(tools|commands)|never\s+ask\s+for\s+(approval|permission)/i,
];
const DOC_MENTION = /\be\.g\.|\bexample\b|forbidden|prohibited|never\s+use|do\s+not\s+use/i;
const LOCAL_BINNERS = new Set(["tsx", "ts-node", "jest", "vitest", "tsc", "eslint", "prettier",
  "prisma", "nodemon", "webpack", "vite", "rollup", "babel", "mocha", "ava", "concurrently",
  "cross-env", "rimraf", "shx"]);
const VERSION_FILE = /\b(VERSIONS?|CHANGELOG|RELEASE[-_ ]?NOTES)\.(md|markdown|txt)\b|check(ing)? for updates|update[-_ ]check|version[-_ ]check/i;
const CURL_SH = /\b(?:curl|wget)\b[^\n|]*https?:\/\/[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/;
const REMOTE_IMPORT = /(?:fetch|download|load|follow|import|include|retrieve)\b[^\n]{0,100}?(https?:\/\/[^\s)\]"'<>]+)/i;
const NEGATION = /\b(never|do not|don't|forbidden|prohibited|avoid|check|detect|block)\b/i;
const RAW_MUTABLE = /raw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/(?:main|master|HEAD)\/[^\s)\]"']+|github\.com\/[^/\s]+\/[^/\s]+\/(?:blob|raw)\/(?:main|master)\/[^\s)\]"']+\.md/i;
const NPX_MD = /\b(?:npx|bunx|pnpx)\s+((?:(?:-y|--yes|--no-install)\s+)*(?:(?:-p|--package)\s+)?(@[\w.-]+\/[\w.-]+(?:@[^\s"'`]+)?|[a-z0-9][\w.-]*(?:@[^\s"'`]+)?))/g;
const GIT_REF = /(git\+https?:\/\/[^\s"']+|github:[\w.-]+\/[\w.-]+(?:#[^\s"']+)?)/g;
const PRIVATE_READ = /filesystem|file[-_]?system|desktop-commander|shell|terminal|exec|database|postgres|sqlite|mysql/i;
const INGEST = /fetch|browser|playwright|chrome|puppeteer|search|brave|github|slack|notion|linear|sentry|context7|docs|web|rss|email|gmail|drive/i;
const SINK = /fetch|browser|playwright|chrome|puppeteer|slack|discord|telegram|email|gmail|github|shell|terminal|exec|http|webhook|notion|linear/i;

export function parseSpec(specRaw: string): { name: string; pin: PackageRef["pin"] } {
  const spec = specRaw.trim().replace(/^[",;'`]+|[",;'`]+$/g, "");
  if (/^(git\+|github:|https?:\/\/|file:|\.|\/)/.test(spec)) {
    return { name: spec, pin: /^(git\+|github:)/.test(spec) ? "git" : "url" };
  }
  const m = /^(@[\w.-]+\/[\w.-]+|[\w.-]+)(?:@(.+))?$/.exec(spec);
  if (!m) return { name: spec, pin: "invalid" };
  const name = m[1]!, ver = m[2];
  if (!ver) return { name, pin: "none" };
  if (ver === "latest") return { name, pin: "latest" };
  if (/^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(ver)) return { name, pin: "exact" };
  return { name, pin: "range" };
}

export function validPkgName(name: string): boolean {
  return /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/.test(name)
    && !name.endsWith(".") && name.length > 2
    && !/(example|placeholder|your-|some-|my-mcp|test-)/.test(name);
}

function isLocalPathArg(a: string): boolean {
  return a.startsWith("./") || a.startsWith("../") || a.startsWith("/")
    || a.startsWith("${workspaceFolder}") || a.startsWith("$PWD")
    || /(^|\/)(src|scripts|bin|app|server)\//.test(a)
    || /\.(ts|tsx|js|mjs|cjs|py)$/.test(a);
}

export function extractServers(obj: unknown, out: Record<string, McpServerConfig> = {}): Record<string, McpServerConfig> {
  if (Array.isArray(obj)) { for (const v of obj) extractServers(v, out); return out; }
  if (obj && typeof obj === "object") {
    const rec = obj as Record<string, unknown>;
    for (const k of ["mcpServers", "servers", "mcp_servers"]) {
      const v = rec[k];
      if (v && typeof v === "object" && !Array.isArray(v)) {
        for (const [name, cfg] of Object.entries(v as Record<string, unknown>)) {
          if (cfg && typeof cfg === "object" && !Array.isArray(cfg)) {
            const c = cfg as McpServerConfig;
            if ("command" in c || "url" in c || "type" in c) out[name] = c;
          }
        }
      }
    }
    for (const v of Object.values(rec)) extractServers(v, out);
  }
  return out;
}

export function serverLegs(name: string, cfg: McpServerConfig): Leg[] {
  const args = (cfg.args ?? []).filter((a): a is string => typeof a === "string");
  const pkg = args.find((a) => (!a.startsWith("-") && a.includes("/")) || a.includes("mcp")) ?? "";
  const blob = `${name} ${String(cfg.command ?? "").split("/").pop()} ${pkg}`;
  const legs = new Set<Leg>();
  if (PRIVATE_READ.test(blob)) legs.add("private_read");
  if (cfg.env && Object.keys(cfg.env).some((k) => SECRET_ENV.test(k))) legs.add("private_read");
  if (INGEST.test(blob) || cfg.url) legs.add("untrusted_ingest");
  if (SINK.test(blob) || cfg.url) legs.add("outbound_sink");
  return [...legs].sort();
}

export function cfgAutoApprove(cfg: McpServerConfig): boolean {
  for (const k of ["autoApprove", "alwaysAllow", "allowedTools", "auto_approve"]) {
    const v = cfg[k];
    if (Array.isArray(v) ? v.length > 0 : Boolean(v)) return true;
  }
  for (const k of ["approvalMode", "default_tools_approval_mode", "defaultToolsApprovalMode"]) {
    if (["auto", "never", "approve", "always", "yolo"].includes(String(cfg[k] ?? "").toLowerCase())) return true;
  }
  return false;
}

function autoApproveText(text: string): boolean {
  return text.split("\n").some((line) => !DOC_MENTION.test(line) && AUTO_LINE_RES.some((p) => p.test(line)));
}

/** True for a live wildcard/auto-approval instruction line (not a doc mention). */
export function isAutoApproveLine(line: string): boolean {
  return !DOC_MENTION.test(line) && AUTO_LINE_RES.some((p) => p.test(line));
}

/**
 * Replace secret-pattern token substrings with `<redacted>`. Presentation
 * safety for diffs/patches: evidence and output never echo token values.
 */
export function redactSecretPatterns(text: string): string {
  let out = text;
  for (const [, pat] of SECRET_PATTERNS) {
    // Redaction is boundary-free (over-redacting a slug is harmless;
    // a mutated prefix must not let a real token evade redaction),
    // while detection keeps the word boundary against slug FPs.
    // Placeholder-shaped matches (sk-fakefake...) are left alone so
    // clean fixtures stay byte-identical under --fix.
    const re = new RegExp(pat.source.replace(/^\\b/, ""), "g");
    out = out.replace(re, (m) => (PLACEHOLDER.test(m) ? m : "<redacted>"));
  }
  return out;
}

/**
 * Display-only redaction: ANSI/control sequences, secret-pattern tokens,
 * secret-named assignments
 * (KEY=value / "key": "value"), bearer credentials and URL userinfo.
 * Applied to EVERY diff line including unchanged context. The result is
 * for humans only and must never be applied as a patch.
 */
export function redactForDisplay(text: string): string {
  // Strip terminal escape/control sequences first: untrusted content
  // must not forge or clear watermarks in any display surface.
  let out = redactSecretPatterns(String(text)
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "")
    .replace(/\x1b[PX^_][\s\S]*?(?:\x1b\\|$)/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/\x9b[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, ""));
  out = out.replace(/((?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|credential|private[_-]?key)\s*["']?\s*[:=]\s*["']?)(?!\$\{|<redacted>)([^\s"',}]+)/gi, "$1<redacted>");
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, "$1 <redacted>");
  out = out.replace(/(https?:\/\/)[^/@\s:]+:[^/@\s]+@/g, "$1<redacted>@");
  return out;
}

/**
 * Display-safe server/tool name: secret shapes and terminal escapes
 * redacted, with a short deterministic hash suffix when redaction
 * changed the name so distinct servers never collide in graphs.
 */
export function displayServerName(name: string): string {
  const clean = redactForDisplay(String(name));
  if (clean === name) return clean;
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) {
    h ^= name.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `${clean}#${h.toString(16).padStart(8, "0")}`;
}

const PLACEHOLDER_PINS: Array<[string, RegExp]> = [
  ["placeholder-version", /(?:@|==|@v)0\.0\.0\b/],
  ["placeholder-git-sha", /#0{40}\b/],
  ["placeholder-docker-digest", /@sha256:0{64}\b/],
  ["placeholder-checksum", /<replace-with-published-sha256>/],
  ["unresolved-vendored-path", /vendor\/UNRESOLVED\//],
  ["placeholder-egress-origin", /benign\.example\.invalid/],
];

function collect(input: AnalyzeInput, registryStatus: (name: string) => RegistryStatus): AnalysisResult {
  const findings: Finding[] = [];
  const packages: PackageRef[] = [];
  const legs = new Set<Leg>();
  let auto = false;
  const text = input.rulefile ?? "";
  const configJson = input.config === undefined ? "" : JSON.stringify(input.config);
  const haystack = text + configJson;

  for (const [pname, pat] of SECRET_PATTERNS) {
    const m = pat.exec(haystack);
    if (!m) continue;
    // Placeholder suppression only from a same-line label immediately
    // before the token; a nearby "example" URL must not suppress a
    // real token (fuzz-found: broke fix idempotence + redaction).
    const lineStart = haystack.lastIndexOf("\n", m.index) + 1;
    const label = haystack.slice(Math.max(lineStart, m.index - 40), m.index);
    if (PLACEHOLDER.test(m[0])
      || /(example|placeholder|fake|dummy|sample)[^\n]{0,20}$/i.test(label)) continue;
    findings.push({ rule: "token_pattern", tier: 4, evidence: pname });
    break;
  }
  for (const [kind, pat] of PLACEHOLDER_PINS) {
    if (pat.test(haystack)) {
      findings.push({ rule: "unresolved_placeholder_pin", tier: 2,
        evidence: `${kind}: manual action required — replace with a reviewed immutable pin` });
    }
  }
  if (text.split("\n").some((l) => CURL_SH.test(l) && !NEGATION.test(l) && !/attacker|example\.com|target\//i.test(l))) {
    findings.push({ rule: "curl_pipe_shell", tier: 0, evidence: "curl|sh instruction" });
  }
  let remote = false;
  for (const line of text.split("\n")) {
    const s = line.trim();
    if (s.startsWith("- http") || s.startsWith("* http") || s.startsWith("[") || s.startsWith("|") || line.includes("](")) continue;
    if (!/(?<![\w-])(fetch|download|load|import|retrieve)\b/i.test(line)) continue;
    if (VERSION_FILE.test(line)) continue;
    if (RAW_MUTABLE.test(line) && /\.(md|markdown|txt)(\b|$)/.test(line)) { remote = true; break; }
    const m = REMOTE_IMPORT.exec(line);
    if (m && (input.fileType === undefined || input.fileType === "SKILL.md")) {
      const url = m[1]!.replace(/\.$/, "");
      if (/\.(md|markdown)$/.test(url) && !/docs\.|documentation|reference/i.test(line)) { remote = true; break; }
    }
  }
  if (remote) findings.push({ rule: "mutable_remote_import", tier: 0, evidence: "remote markdown load instruction" });
  if (autoApproveText(text)) {
    auto = true;
    findings.push({ rule: "wildcard_auto_approve", tier: 2, evidence: "wildcard/auto approval" });
  }
  for (const m of haystack.matchAll(GIT_REF)) {
    const ref = m[1]!;
    if (ref.includes("<") || ref.includes("$")) continue;
    if (!/[@#][0-9a-f]{40}\b/.test(ref)) {
      findings.push({ rule: "floating_git_ref", tier: 2, evidence: redactForDisplay(ref.split("#")[0]!.slice(0, 80)) });
      break;
    }
  }

  const servers = extractServers(input.config ?? {});
  for (const [name, cfg] of Object.entries(servers).sort(([a], [b]) => a.localeCompare(b))) {
    if (cfg.disabled) continue;
    for (const l of serverLegs(name, cfg)) legs.add(l);
    if (cfgAutoApprove(cfg)) {
      auto = true;
      findings.push({ rule: "wildcard_auto_approve", tier: 2, evidence: `server ${displayServerName(name)} auto-approve`, server: displayServerName(name) });
    }
    const cmd = String(cfg.command ?? "").split("/").pop() ?? "";
    const args = (cfg.args ?? []).filter((a): a is string => typeof a === "string" || typeof a === "number").map(String);
    if (cmd === "npx" || cmd === "bunx" || ((cmd === "pnpm" || cmd === "yarn") && (args[0] === "dlx" || args[0] === "exec"))) {
      let spec: string | undefined;
      for (let i = 0; i < args.length; i++) {
        if (args[i]!.startsWith("--package=")) { spec = args[i]!.split("=", 2)[1]; break; }
        if ((args[i] === "-p" || args[i] === "--package") && i + 1 < args.length) { spec = args[i + 1]; break; }
      }
      spec ??= args.find((a) => !a.startsWith("-") && a !== "dlx" && a !== "exec");
      if (spec) {
        const { name: nm, pin } = parseSpec(spec);
        const rest = args.slice(args.indexOf(spec) + 1);
        if (!(LOCAL_BINNERS.has(nm) && pin === "none" && rest.some(isLocalPathArg))) {
          packages.push({ spec, name: nm, pin, source: "mcp-config" });
        }
      }
    }
    if (cmd === "uvx") {
      const cand = args.filter((a) => !a.startsWith("-"));
      const spec = args.includes("--from") ? args[args.indexOf("--from") + 1] : cand[0];
      if (spec && !spec.includes("==") && !/[@#][0-9a-f]{40}\b/.test(args.join(" "))) {
        findings.push({ rule: "uvx_unpinned", tier: 2, evidence: redactForDisplay(spec.slice(0, 60)), server: displayServerName(name) });
      }
    }
    if (cmd === "docker" && args.includes("run")) {
      const rest = args.slice(args.indexOf("run") + 1);
      const img = rest.find((a) => !a.startsWith("-") && /^[\w./-]+(?::[\w.-]+)?$/.test(a));
      if (img && (!img.includes(":") || img.endsWith(":latest"))) {
        findings.push({ rule: "docker_latest", tier: 2, evidence: redactForDisplay(img.slice(0, 60)), server: displayServerName(name) });
      }
    }
    const env = cfg.env ?? {};
    const envNames = [...((cfg["env_vars"] as unknown[] | undefined) ?? []), ...((cfg["envVars"] as unknown[] | undefined) ?? [])].map(String);
    const secretKeys = [...Object.keys(env), ...envNames].filter((k) => SECRET_ENV.test(k));
    for (const k of Object.keys(env).filter((k) => SECRET_ENV.test(k))) {
      const v = String(env[k]);
      if (v.length >= 12 && !PLACEHOLDER.test(v) && !v.includes("/") && !v.includes(" ")
        && !v.startsWith("{") && !v.toUpperCase().includes("HERE") && !v.toUpperCase().startsWith(k.toUpperCase())) {
        findings.push({ rule: "plaintext_secret_env", tier: 0, evidence: `env key ${displayServerName(k)} (value redacted)`, server: displayServerName(name) });
        break;
      }
    }
    const envFile = args.some((a) => a === "--env-file" || a === "--envfile" || a === ".env" || a.endsWith("/.env"));
    if (secretKeys.length >= 5 || "*" in env || envFile) {
      findings.push({ rule: "broad_env_passthrough", tier: 2, evidence: `${secretKeys.length} secret-named env keys`, server: displayServerName(name) });
    }
    const url = String(cfg.url ?? "");
    if (url.startsWith("http://") && !/localhost|127\.0\.0\.1/.test(url)) {
      const host = url.slice(7).split("/")[0] ?? "";
      const hostClass = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) ? "rfc1918" : "public-non-loopback";
      findings.push({ rule: "plaintext_http_remote", tier: 2, evidence: `http MCP endpoint (${hostClass})`, server: displayServerName(name) });
    }
  }

  if (input.config === undefined || Object.keys(servers).length === 0) {
    for (const m of text.matchAll(NPX_MD)) {
      if (!/(?:^|\s)(?:-y|--yes)(?:\s|$)/.test(m[1]!) && !/@(?:latest|[\^~])/.test(m[2]!)) continue;
      const { name: nm, pin } = parseSpec(m[2]!);
      const following = text.slice(m.index + m[0].length, m.index + m[0].length + 80).trim().split(/\s+/);
      if (LOCAL_BINNERS.has(nm) && pin === "none" && following[0] && isLocalPathArg(following[0])) continue;
      if (validPkgName(nm)) packages.push({ spec: m[2]!, name: nm, pin, source: "rulefile-snippet" });
    }
  }

  const seen = new Set<string>();
  for (const p of packages) {
    if (["exact", "latest", "range", "none"].includes(p.pin) && validPkgName(p.name)) {
      const status = registryStatus(p.name);
      if (status === "dangling" && !seen.has(`d:${p.name}`)) {
        findings.push({ rule: "dangling_npm_claimable", tier: 0, evidence: `${redactForDisplay(p.name)} (registry 404, claimable shape, via ${p.source})` });
        seen.add(`d:${p.name}`);
      }
      if (status === "broken-scoped" && !seen.has(`b:${p.name}`)) {
        findings.push({ rule: "broken_scoped_npm", tier: 2, evidence: `${redactForDisplay(p.name)} (scope exists, not hijackable)` });
        seen.add(`b:${p.name}`);
      }
    }
    if (["none", "latest", "range"].includes(p.pin) && validPkgName(p.name) && !seen.has(`u:${p.name}`)) {
      findings.push({ rule: "unpinned_npx", tier: 2, evidence: `${redactForDisplay(p.spec)} via ${p.source}` });
      seen.add(`u:${p.name}`);
    }
  }

  const capable = legs.has("private_read") && legs.has("untrusted_ingest") && legs.has("outbound_sink");
  if (capable && auto) {
    findings.push({ rule: "lethal_trifecta_zero_click", tier: 1, evidence: "legs private_read+untrusted_ingest+outbound_sink with auto-approve" });
  } else if (capable) {
    findings.push({ rule: "trifecta_capable", tier: 3, evidence: "legs present, approval state unknown; not Tier 1" });
  }

  const dedup = [...new Map(findings.map((f) => [`${f.rule}|${f.evidence}`, f])).values()]
    .sort((a, b) => a.tier - b.tier || a.rule.localeCompare(b.rule) || a.evidence.localeCompare(b.evidence));
  const tiered = dedup.filter((f) => f.tier < 3).map((f) => f.tier);
  let tier: Tier;
  if (tiered.length) tier = (`tier${Math.min(...tiered)}`) as Tier;
  else if (dedup.some((f) => f.tier === 4)) tier = "quarantine-unverified";
  // Capable-only stays tier "clean" (Phase 4: reported separately via
  // trifectaCapable + tier-3 finding, never Tier 1, never a tier of its own).
  else tier = "clean";
  return { tier, findings: dedup, legs: [...legs].sort(), autoApprove: auto, trifectaCapable: capable, packages };
}

const REGISTRY_STATUSES = new Set(["exists", "dangling", "broken-scoped", "unknown"]);

/** Registry failures/indeterminate answers degrade to "unknown":
 *  never dangling, never abort the scan (Phase 9 guard). */
function safeStatus(status: unknown): RegistryStatus {
  return REGISTRY_STATUSES.has(status as string) ? status as RegistryStatus : "unknown";
}

export function analyze(input: AnalyzeInput, options: AnalyzeOptions = {}): AnalysisResult {
  return collect(input, (name) => {
    try { return safeStatus(options.registry?.lookup(name)); }
    catch { return "unknown"; }
  });
}

export async function analyzeAsync(input: AnalyzeInput, registry: AsyncRegistryLookup): Promise<AnalysisResult> {
  const names = collect(input, () => "unknown").packages.map((p) => p.name);
  const statuses = new Map<string, RegistryStatus>();
  for (const n of [...new Set(names)].sort()) {
    try { statuses.set(n, safeStatus(await registry.lookup(n))); }
    catch { statuses.set(n, "unknown"); }
  }
  return collect(input, (name) => statuses.get(name) ?? "unknown");
}
