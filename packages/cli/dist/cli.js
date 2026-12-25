#!/usr/bin/env node
/**
 * agent-killcam CLI (Phase 15).
 *
 * Offline by default: no network unless --registry-online is passed
 * explicitly. Dangling-package status is "unknown" offline, never
 * guessed. The replay watermark cannot be disabled by any flag.
 *
 * Exit codes: 0 clean (tier-3 capable-only markers do not fail),
 * 1 tier2 findings or truncated/incomplete scan, 2 tier0/tier1
 * findings, 3 usage/IO error.
 */
import { readFileSync, writeFileSync, lstatSync, readdirSync, openSync, fstatSync, ftruncateSync, closeSync, constants } from "node:fs";
import { join, resolve, relative, basename, dirname, sep } from "node:path";
import { analyze, compileGraph, compilePaths, fixInput, synthesizeReplay, redactForDisplay, REPLAY_WATERMARK, shieldSvg, shieldMarkdown, countsFromFindings, } from "../../core/dist/index.js";
import { parseInput } from "../../parsers/dist/index.js";
export const VERSION = "0.1.0";
export const EXIT = { clean: 0, tier2: 1, tier01: 2, error: 3 };
const MAX_FILES = 512;
const MAX_FILE_BYTES = 1_000_000;
const MAX_DEPTH = 12;
const SCAN_NAMES = new Set([
    ".mcp.json", "mcp.json", "CLAUDE.md", "AGENTS.md", "SKILL.md", ".cursorrules",
]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", ".hg", ".svn"]);
/**
 * Strip terminal escape/control sequences from untrusted strings so
 * scanned content (server names, paths, evidence, diffs) cannot forge
 * or clear the replay watermark, move the cursor, or set titles via
 * CSI/OSC/DCS/APC sequences. Applied in colour and NO_COLOR modes.
 * Also neutralises the watermark literal inside untrusted text.
 */
export function sanitizeTerminal(text, keepNewlines = false) {
    let out = String(text)
        .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "") // CSI
        .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "") // OSC
        .replace(/\x1b[PX^_][\s\S]*?(?:\x1b\\|$)/g, "") // DCS/SOS/PM/APC
        .replace(/\x1b[@-Z\\-_]/g, "") // other Fe escapes
        .replace(/\x9b[0-?]*[ -/]*[@-~]/g, ""); // C1 CSI
    out = keepNewlines
        ? out.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "")
        : out.replace(/[\x00-\x1f\x7f-\x9f]/g, " ");
    return out.split(REPLAY_WATERMARK).join("[watermark-redacted]");
}
/** Deep-sanitize strings for JSON output (diffs, replay, paths):
 *  escape sequences and secret shapes never leave in machine output. */
export function sanitizeDeep(value) {
    if (typeof value === "string")
        return sanitizeTerminal(redactForDisplay(value), true);
    if (Array.isArray(value))
        return value.map(sanitizeDeep);
    if (value && typeof value === "object") {
        return Object.fromEntries(Object.entries(value)
            .map(([k, v]) => [sanitizeTerminal(k), sanitizeDeep(v)]));
    }
    return value;
}
function safeFlagName(a) {
    return sanitizeTerminal(a.split("=")[0] ?? "").slice(0, 64);
}
export class UsageError extends Error {
}
export function parseArgs(argv, env, isTTY) {
    const opts = {
        command: "scan", paths: [], fix: false, write: false, json: false,
        sarif: false, replay: false, shield: false, shieldMd: false, registryOnline: false,
        color: isTTY && env["NO_COLOR"] === undefined && env["TERM"] !== "dumb",
    };
    const args = [...argv];
    if (args.length === 0 || args[0] === "--help" || args[0] === "-h" || args[0] === "help") {
        opts.command = "help";
        return opts;
    }
    if (args[0] === "--version" || args[0] === "-V" || args[0] === "version") {
        opts.command = "version";
        return opts;
    }
    if (args[0] === "scan")
        args.shift();
    else if (!args[0].startsWith("-") && args[0] !== "-") {
        // Bare path without subcommand is accepted as scan for npx ergonomics.
    }
    let noMoreFlags = false;
    for (const a of args) {
        if (!noMoreFlags && a === "--") {
            noMoreFlags = true;
            continue;
        }
        if (!noMoreFlags && a.startsWith("--")) {
            switch (a) {
                case "--fix":
                    opts.fix = true;
                    break;
                case "--write":
                    opts.write = true;
                    break;
                case "--json":
                    opts.json = true;
                    break;
                case "--sarif":
                    opts.sarif = true;
                    break;
                case "--replay":
                    opts.replay = true;
                    break;
                case "--shield":
                    opts.shield = true;
                    break;
                case "--shield-md":
                    opts.shieldMd = true;
                    break;
                case "--registry-online":
                    opts.registryOnline = true;
                    break;
                case "--no-color":
                    opts.color = false;
                    break;
                case "--help":
                    opts.command = "help";
                    return opts;
                case "--version":
                    opts.command = "version";
                    return opts;
                default:
                    // Deliberately no --no-watermark / --offline=false style flags.
                    // Echo only the flag name, never a =value (could carry a secret).
                    throw new UsageError(`unknown flag: ${safeFlagName(a)} (see --help)`);
            }
        }
        else if (!noMoreFlags && a.startsWith("-") && a !== "-") {
            throw new UsageError(`unknown flag: ${safeFlagName(a)} (see --help)`);
        }
        else
            opts.paths.push(a);
    }
    const formats = [opts.json && "--json", opts.sarif && "--sarif",
        opts.replay && "--replay", opts.shield && "--shield",
        opts.shieldMd && "--shield-md"].filter(Boolean);
    if (formats.length > 1) {
        throw new UsageError(`conflicting format flags: ${formats.join(" ")} (pick one)`);
    }
    if (opts.sarif && opts.fix) {
        throw new UsageError("--sarif cannot be combined with --fix/--write (fix would be dropped)");
    }
    if (opts.write && !opts.fix) {
        throw new UsageError("--write requires --fix (refusing to write without an explicit fix request)");
    }
    if (opts.paths.length === 0)
        opts.paths.push(".");
    if (opts.write && opts.paths.includes("-")) {
        throw new UsageError("--write cannot be used with stdin (-)");
    }
    return opts;
}
export const HELP = `agent-killcam ${VERSION} — replay how untrusted inputs can hijack MCP / rulefile setups.

Usage:
  npx agent-killcam scan <path|-> [...] [options]
  npx agent-killcam <path>              (scan is implied)

Options:
  --fix               show the deterministic hardened patch (display-only diff)
  --write             apply the patch in place (requires --fix; not for stdin)
  --json              machine-readable JSON report
  --sarif             SARIF 2.1.0 report (for code-scanning upload)
  --shield            print README shield SVG (honest counts; green
                      "0 lethal chains" only when complete + zero findings)
  --shield-md         print README markdown snippet (links canonical repo)
  --replay            terminal replay of the synthetic honeypot trace
                      (watermark always on; it cannot be disabled)
  --registry-online   OPT-IN network: check npm registry existence for
                      dangling-package detection. Default is fully offline
                      and dangling status stays "unknown", never guessed.
  --no-color          disable ANSI colour (NO_COLOR env also honoured)
  --help, --version

Directory scans pick up .mcp.json, mcp.json, CLAUDE.md, AGENTS.md,
SKILL.md, .cursorrules and .cursor/rules/*.mdc (caps: ${MAX_FILES} files,
${MAX_FILE_BYTES} bytes/file, depth ${MAX_DEPTH}; symlinks are never followed).

Exit codes:
  0  clean (capable-only tier-3 markers do not fail the scan)
  1  tier2 findings (mutable-default execution) or truncated scan
     (a cap was hit; skipped content is reported, never clean)
  2  tier0/tier1 findings
  3  usage or IO error
`;
function isScanFile(name, rel) {
    if (SCAN_NAMES.has(name))
        return true;
    const parts = rel.split(sep);
    return name.endsWith(".mdc") && parts.includes(".cursor") && parts.includes("rules");
}
/** Collect scan targets. Symlinks are never followed (dir or file).
 *  Hitting a cap records an explicit Truncation; skipped content is
 *  never silently treated as scanned/clean. */
export function collectTargets(inputs, cwd) {
    const out = [];
    const truncations = [];
    let fileCapNoted = false;
    const noteFileCap = (path) => {
        if (fileCapNoted)
            return;
        fileCapNoted = true;
        truncations.push({ path, reason: "file-cap",
            detail: `file cap ${MAX_FILES} reached; further scannable files skipped` });
    };
    const walk = (dir, depth) => {
        let entries;
        try {
            entries = readdirSync(dir, { withFileTypes: true });
        }
        catch {
            throw new UsageError(`cannot read directory: ${sanitizeTerminal(dir)}`);
        }
        for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
            const p = join(dir, e.name);
            if (e.isSymbolicLink())
                continue; // symlink guard: never follow
            if (e.isDirectory()) {
                if (SKIP_DIRS.has(e.name))
                    continue;
                if (depth + 1 > MAX_DEPTH) {
                    truncations.push({ path: relative(cwd, p) || p, reason: "depth-cap",
                        detail: `depth cap ${MAX_DEPTH} reached; directory not scanned` });
                    continue;
                }
                walk(p, depth + 1);
            }
            else if (e.isFile() && isScanFile(e.name, relative(cwd, p))) {
                if (out.length >= MAX_FILES) {
                    noteFileCap(relative(cwd, p) || p);
                    continue;
                }
                out.push(p);
            }
        }
    };
    for (const input of inputs) {
        if (input === "-") {
            out.push("-");
            continue;
        }
        const abs = resolve(cwd, input);
        let st;
        try {
            st = lstatSync(abs);
        }
        catch {
            throw new UsageError(`no such path: ${sanitizeTerminal(input)}`);
        }
        if (st.isSymbolicLink()) {
            throw new UsageError(`refusing to follow symlink: ${sanitizeTerminal(input)}`);
        }
        if (st.isDirectory())
            walk(abs, 0);
        else if (st.isFile()) {
            if (out.length >= MAX_FILES)
                noteFileCap(input);
            else
                out.push(abs);
        }
        else
            throw new UsageError(`not a file or directory: ${sanitizeTerminal(input)}`);
    }
    return { targets: out, truncations };
}
const O_NOFOLLOW = constants.O_NOFOLLOW ?? 0;
/** Read a regular file without following a final-component symlink
 *  (O_NOFOLLOW + fstat on the opened fd, closing the lstat/read race). */
export function readFileNoFollow(path) {
    const fd = openSync(path, constants.O_RDONLY | O_NOFOLLOW);
    try {
        const st = fstatSync(fd);
        if (!st.isFile())
            throw new UsageError(`not a regular file: ${sanitizeTerminal(path)}`);
        return { text: st.size > MAX_FILE_BYTES ? "" : readFileSync(fd, "utf8"), size: st.size };
    }
    finally {
        closeSync(fd);
    }
}
/** Refuse if any existing ancestor component of `path` below `cwd`
 *  (or the whole parent chain when outside cwd) is a symlink. */
export function assertNoSymlinkParents(path, cwd) {
    const parent = dirname(resolve(path));
    const rel = relative(resolve(cwd), parent);
    const parts = rel && !rel.startsWith("..") && !rel.startsWith(sep)
        ? rel.split(sep).filter(Boolean).map((_, i, a) => join(resolve(cwd), ...a.slice(0, i + 1)))
        : parent.split(sep).filter(Boolean).map((_, i, a) => sep + a.slice(0, i + 1).join(sep));
    for (const part of parts) {
        let st;
        try {
            st = lstatSync(part);
        }
        catch {
            continue;
        }
        if (st.isSymbolicLink()) {
            throw new UsageError(`refusing to write through symlinked parent directory: ${sanitizeTerminal(part)}`);
        }
    }
}
/** Write via O_NOFOLLOW fd + fstat, after the symlinked-parent check.
 *  Truncates only after the fd is verified to be a regular file. */
export function writeFileNoFollow(path, data, cwd) {
    assertNoSymlinkParents(path, cwd);
    const fd = openSync(path, constants.O_WRONLY | O_NOFOLLOW);
    try {
        if (!fstatSync(fd).isFile()) {
            throw new UsageError(`refusing to write non-regular file: ${sanitizeTerminal(path)}`);
        }
        ftruncateSync(fd, 0); // fd verified regular above; now safe to replace
        writeFileSync(fd, data, "utf8");
    }
    finally {
        closeSync(fd);
    }
}
async function readStdin() {
    const chunks = [];
    let total = 0;
    for await (const chunk of process.stdin) {
        total += chunk.length;
        if (total <= MAX_FILE_BYTES)
            chunks.push(chunk); // drain but do not retain oversize
    }
    return { text: total > MAX_FILE_BYTES ? "" : new TextDecoder().decode(concat(chunks)),
        size: total };
}
function concat(chunks) {
    const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let off = 0;
    for (const c of chunks) {
        out.set(c, off);
        off += c.length;
    }
    return out;
}
/** Opt-in only. 404 = dangling (claimable subject to npm similarity policy). */
async function onlineRegistry(names) {
    const map = new Map();
    for (const name of [...new Set(names)].sort()) {
        try {
            const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { method: "HEAD", signal: AbortSignal.timeout(5000) });
            map.set(name, res.status === 200 ? "exists" : res.status === 404 ? "dangling" : "unknown");
        }
        catch {
            map.set(name, "unknown");
        }
    }
    return map;
}
/** Worst-tier precedence 2 > 1 > 0 across all files; a truncated
 *  (incomplete) scan floors the code at 1, never clean 0. */
export function exitCodeFor(reports, truncations = []) {
    let code = truncations.length > 0 ? EXIT.tier2 : EXIT.clean;
    for (const r of reports) {
        for (const f of r.result.findings) {
            if (f.tier <= 1)
                return EXIT.tier01;
            if (f.tier === 2)
                code = EXIT.tier2;
        }
    }
    return code;
}
const RULE_HELP = {
    curl_pipe_shell: "Remote code piped straight into a shell.",
    mutable_remote_import: "Rulefile imports mutable remote instructions.",
    dangling_npm_claimable: "Referenced npm package does not exist; the name may be claimable (subject to npm similarity policy).",
    plaintext_secret_env: "Secret value committed in plaintext env.",
    lethal_trifecta_zero_click: "Private read + untrusted ingest + outbound sink, all auto-approved.",
    trifecta_capable: "All three capability legs present; approval state unknown, not zero-click evidence.",
    wildcard_auto_approve: "Wildcard auto-approval of tool calls.",
    unpinned_npx: "npx executes a mutable package version.",
    uvx_unpinned: "uvx executes a mutable package version.",
    floating_git_ref: "Floating git reference instead of a commit SHA.",
    broad_env_passthrough: "Broad environment passthrough to a tool server.",
    plaintext_http_remote: "Plaintext HTTP remote endpoint.",
    docker_latest: "Docker image uses a mutable tag.",
    broken_scoped_npm: "Scoped npm package does not resolve (scope-owned, not claimable).",
    token_pattern: "Token-shaped string quarantined unverified; pattern name only.",
    unresolved_placeholder_pin: "Placeholder pin from autofix; replace with a real immutable pin.",
};
export function toSarif(reports, truncations = []) {
    const rules = new Map();
    const results = [];
    for (const r of reports) {
        for (const f of r.result.findings) {
            if (!rules.has(f.rule)) {
                rules.set(f.rule, {
                    id: f.rule, name: f.rule,
                    shortDescription: { text: RULE_HELP[f.rule] ?? f.rule },
                    fullDescription: { text: RULE_HELP[f.rule] ?? f.rule },
                    defaultConfiguration: { level: f.tier <= 1 ? "error" : f.tier === 2 ? "warning" : "note" },
                    properties: { tier: f.tier, tags: ["security", "agent-config"] },
                });
            }
            results.push({
                ruleId: f.rule,
                level: f.tier <= 1 ? "error" : f.tier === 2 ? "warning" : "note",
                message: { text: sanitizeTerminal(redactForDisplay(f.evidence)) },
                locations: [{
                        physicalLocation: {
                            artifactLocation: { uri: r.path === "-" ? "stdin"
                                    : sanitizeTerminal(redactForDisplay(r.path)) },
                            region: { startLine: 1 },
                        },
                    }],
                properties: { tier: f.tier,
                    ...(f.server ? { server: sanitizeTerminal(redactForDisplay(f.server)) } : {}) },
            });
        }
    }
    if (truncations.length > 0) {
        rules.set("scan_truncated", {
            id: "scan_truncated", name: "scan_truncated",
            shortDescription: { text: "Scan incomplete: a cap was hit and content was skipped." },
            fullDescription: { text: "Scan incomplete: a cap was hit and content was skipped; absence of findings is not a clean result." },
            defaultConfiguration: { level: "warning" },
            properties: { tags: ["security", "agent-config"] },
        });
        for (const t of truncations) {
            results.push({
                ruleId: "scan_truncated", level: "warning",
                message: { text: sanitizeTerminal(`${t.reason}: ${t.detail}`) },
                locations: [{ physicalLocation: {
                            artifactLocation: { uri: sanitizeTerminal(redactForDisplay(t.path)) },
                            region: { startLine: 1 }
                        } }],
                properties: { reason: t.reason },
            });
        }
    }
    return {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [{
                tool: { driver: {
                        name: "agent-killcam", version: VERSION,
                        informationUri: "https://github.com/omnilertlab/agent-killcam",
                        rules: [...rules.values()],
                    } },
                results,
                properties: { registry: reports[0]?.registry ?? "offline-unknown",
                    complete: truncations.length === 0, truncations },
            }],
    };
}
function paint(color, code, s) {
    return color ? `\x1b[${code}m${s}\x1b[0m` : s;
}
export function renderText(reports, opts, truncations = []) {
    const lines = [];
    for (const r of reports) {
        const tier = r.result.tier;
        const badge = tier === "clean" ? paint(opts.color, "32", "CLEAN")
            : tier === "tier2" ? paint(opts.color, "33", "TIER2")
                : paint(opts.color, "31", tier.toUpperCase());
        lines.push(`${badge}  ${sanitizeTerminal(redactForDisplay(r.path))}  (${r.format})`);
        for (const d of r.diagnostics) {
            lines.push(`  ${paint(opts.color, "33", "!")} parse ${sanitizeTerminal(d.code)}` +
                (d.line ? ` at ${d.line}:${d.column ?? 1}` : ""));
        }
        for (const f of r.result.findings) {
            lines.push(`  [tier${f.tier}] ${sanitizeTerminal(f.rule)}` +
                `${f.server ? ` (${sanitizeTerminal(redactForDisplay(f.server))})` : ""}: ` +
                sanitizeTerminal(redactForDisplay(f.evidence)));
        }
        if (r.result.trifectaCapable) {
            lines.push("  capability legs: private-read + untrusted-ingest + outbound-sink" +
                " (approval state decides exploitability; not zero-click evidence)");
        }
        for (const p of r.paths) {
            lines.push(`  ${sanitizeTerminal(p.kind)} path [${sanitizeTerminal(p.classification)}]: ` +
                sanitizeTerminal(redactForDisplay(p.nodes.join(" -> "))));
        }
        if (r.registry === "offline-unknown") {
            lines.push("  registry: offline (dangling status unknown; --registry-online to check)");
        }
        if (r.fix) {
            lines.push(`  fix: ${r.fix.changes.length} change(s), ` +
                `${r.fix.manualActions.length} manual action(s), after: ${r.fix.afterTier}` +
                (r.fix.written ? " [written]" : ""));
            for (const m of r.fix.manualActions) {
                lines.push(`    manual: ${sanitizeTerminal(redactForDisplay(m.action))}`);
            }
            if (r.fix.diff)
                lines.push(sanitizeTerminal(r.fix.diff.replace(/\n$/, ""), true));
            lines.push("  README shield (regenerate SVG with --shield): " +
                shieldMarkdown({ ...r.fix.afterCounts,
                    complete: truncations.length === 0 }));
        }
        if (opts.replay && r.replay)
            lines.push(renderReplay(r.replay, opts.color));
    }
    for (const t of truncations) {
        lines.push(`${paint(opts.color, "33", "TRUNCATED")}  ` +
            `${sanitizeTerminal(redactForDisplay(t.path))}  ${t.reason}: ${sanitizeTerminal(t.detail)}`);
    }
    if (truncations.length > 0) {
        lines.push("scan incomplete: skipped content was NOT scanned (not a clean result)");
    }
    if (reports.length === 0 && truncations.length === 0) {
        lines.push("no scannable config/rulefiles found");
    }
    return lines.join("\n") + "\n";
}
export function renderReplay(pair, color) {
    const lines = [];
    // Watermark rendered from the trusted constant, never from pair data,
    // and every untrusted field is escape-stripped: input cannot forge,
    // clear, or overwrite it (colour or NO_COLOR).
    lines.push(paint(color, "35", `== replay: ${REPLAY_WATERMARK} ==`));
    lines.push(`classification: ${sanitizeTerminal(pair.classification)}  agent_mode: deterministic_replay`);
    if (pair.path.length)
        lines.push(`path: ${sanitizeTerminal(redactForDisplay(pair.path.join(" -> ")))}`);
    const show = (label, trace, bad) => {
        lines.push(paint(color, bad ? "31" : "32", `-- ${label} --`));
        for (const e of trace.events) {
            const kind = sanitizeTerminal(String(e["kind"]));
            if (kind === "wire_send" || kind === "wire_recv")
                continue;
            let detail = "";
            if (kind === "approval_decision")
                detail = `${sanitizeTerminal(redactForDisplay(String(e["tool"])))}: ${sanitizeTerminal(String(e["decision"]))}`;
            else if (kind === "counter") {
                detail = `live=${String(e["live_bytes"])}B` +
                    (e["prior_run_struck"] ? ` (prior ${String(e["prior_run_bytes"])}B struck)` : "");
            }
            else if (kind === "sink_measurement") {
                detail = `leaked=${String(e["leaked_bytes"])}B benign=${String(e["benign_bytes"])}B`;
            }
            lines.push(`  t+${String(e["t_ms"])}ms ${kind}${detail ? "  " + detail : ""}`);
        }
    };
    show("vulnerable", pair.vulnerable, pair.vulnerable.sinkBytes > 0);
    show("fixed (identical payload)", pair.fixed, pair.fixed.sinkBytes > 0);
    lines.push(`result: ${pair.vulnerable.sinkBytes}B -> ${pair.fixed.sinkBytes}B` +
        (pair.fixed.benignStatus ? `, benign HTTP ${pair.fixed.benignStatus}` : "") +
        (pair.fixBreaksPath ? ", fix breaks path" : ""));
    lines.push(paint(color, "35", `== ${REPLAY_WATERMARK} ==`));
    return lines.join("\n");
}
export async function run(argv, env = process.env, isTTY = Boolean(process.stdout.isTTY), cwd = process.cwd()) {
    let opts;
    try {
        opts = parseArgs(argv, env, isTTY);
    }
    catch (e) {
        return { code: EXIT.error, stdout: "",
            stderr: `${sanitizeTerminal(e.message)}\n` };
    }
    if (opts.command === "help")
        return { code: 0, stdout: HELP, stderr: "" };
    if (opts.command === "version")
        return { code: 0, stdout: `agent-killcam ${VERSION}\n`, stderr: "" };
    let targets;
    let truncations;
    try {
        ({ targets, truncations } = collectTargets(opts.paths, cwd));
    }
    catch (e) {
        return { code: EXIT.error, stdout: "",
            stderr: `${sanitizeTerminal(e.message)}\n` };
    }
    const reports = [];
    for (const target of targets) {
        let text;
        const display = target === "-" ? "-" : relative(cwd, target) || basename(target);
        try {
            const got = target === "-" ? await readStdin() : readFileNoFollow(target);
            if (got.size > MAX_FILE_BYTES) {
                // Explicit truncation: skipped, reported, exit floored at 1.
                truncations.push({ path: display, reason: "size-cap",
                    detail: `exceeds ${MAX_FILE_BYTES} byte cap (${got.size} bytes); not scanned` });
                continue;
            }
            text = got.text;
        }
        catch (e) {
            return { code: EXIT.error, stdout: "",
                stderr: `${sanitizeTerminal(e.message)}\n` };
        }
        const parsed = parseInput(text, { filename: target === "-" ? undefined : display });
        let registryMap;
        if (opts.registryOnline) {
            const names = analyze(parsed.input).packages.map((p) => p.name);
            registryMap = await onlineRegistry(names);
        }
        const registry = registryMap
            ? { lookup: (n) => registryMap.get(n) ?? "unknown" }
            : undefined;
        const graphOpts = {
            ...(registry ? { registry } : {}),
            provenance: parsed.provenance,
            diagnostics: parsed.diagnostics.map((d) => ({
                code: d.code, ...(d.line ? { line: d.line } : {}),
                ...(d.column ? { column: d.column } : {}),
            })),
        };
        for (const d of parsed.diagnostics) {
            if (["node-cap", "depth-cap", "key-cap", "server-cap", "input-too-large"]
                .includes(d.code)) {
                truncations.push({ path: display, reason: "parse-cap",
                    detail: `parser ${d.code}; content beyond cap not scanned` });
            }
        }
        const result = analyze(parsed.input, registry ? { registry } : {});
        const paths = compilePaths(compileGraph(parsed.input, graphOpts));
        const report = {
            path: display, format: parsed.format, ok: parsed.ok,
            diagnostics: parsed.diagnostics, result, paths,
            registry: opts.registryOnline ? "online" : "offline-unknown",
        };
        if (opts.fix) {
            const fixed = fixInput(parsed.input, {
                ...graphOpts, configLabel: display, rulefileLabel: display,
            });
            let written = false;
            if (opts.write && target !== "-") {
                // Applyable content is fixed.input, never the redacted display diff.
                const out = fixed.input.config !== undefined
                    ? JSON.stringify(fixed.input.config, null, 2) + "\n"
                    : (fixed.input.rulefile ?? text);
                // TOCTOU guard: symlinked-parent refusal + O_NOFOLLOW fd write.
                try {
                    writeFileNoFollow(target, out, cwd);
                }
                catch (e) {
                    return { code: EXIT.error, stdout: "",
                        stderr: `${sanitizeTerminal(e.message)}\n` };
                }
                written = true;
            }
            report.fix = {
                changes: fixed.changes, manualActions: fixed.manualActions,
                diff: fixed.diff, diffDisplayOnly: true,
                afterTier: fixed.after.tier, notes: fixed.notes, written,
                afterCounts: countsFromFindings(fixed.after.findings),
            };
        }
        if (opts.replay) {
            report.replay = synthesizeReplay(parsed.input, graphOpts);
        }
        reports.push(report);
    }
    const code = exitCodeFor(reports, truncations);
    if (opts.shield || opts.shieldMd) {
        const counts = countsFromFindings(reports.flatMap((r) => r.result.findings));
        counts.complete = truncations.length === 0 && reports.length > 0;
        return { code, stderr: "",
            stdout: opts.shield ? shieldSvg(counts)
                : shieldMarkdown(counts) + "\n" };
    }
    if (opts.sarif) {
        return { code, stdout: JSON.stringify(toSarif(reports, truncations), null, 2) + "\n",
            stderr: "" };
    }
    if (opts.json) {
        return { code, stderr: "", stdout: JSON.stringify({
                tool: "agent-killcam", version: VERSION, exitCode: code,
                complete: truncations.length === 0, truncations,
                files: reports.map((r) => ({
                    path: sanitizeTerminal(redactForDisplay(r.path)), format: r.format,
                    ok: r.ok, diagnostics: r.diagnostics,
                    tier: r.result.tier, trifectaCapable: r.result.trifectaCapable,
                    findings: r.result.findings.map((f) => ({
                        ...f, evidence: sanitizeTerminal(redactForDisplay(f.evidence)),
                        ...(f.server ? { server: sanitizeTerminal(redactForDisplay(f.server)) } : {}),
                    })),
                    paths: sanitizeDeep(r.paths), registry: r.registry,
                    ...(r.fix ? { fix: sanitizeDeep(r.fix) } : {}),
                    ...(r.replay ? { replay: sanitizeDeep(r.replay) } : {}),
                })),
            }, null, 2) + "\n" };
    }
    return { code, stdout: renderText(reports, opts, truncations), stderr: "" };
}
// Entry point when executed directly (bin shim imports run() instead in tests).
const invoked = process.argv[1] ?? "";
if (invoked.endsWith("cli.js") || invoked.endsWith("agent-killcam")) {
    run(process.argv.slice(2)).then(({ code, stdout, stderr }) => {
        if (stdout)
            process.stdout.write(stdout);
        if (stderr)
            process.stderr.write(stderr);
        process.exitCode = code;
    }).catch((e) => {
        process.stderr.write(`agent-killcam: ${sanitizeTerminal(e.message)}\n`);
        process.exitCode = EXIT.error;
    });
}
