export const MAX_INPUT_BYTES = 1_000_000;
const MAX_DEPTH = 32;
const MAX_NODES = 50_000;
const MAX_KEYS_PER_OBJECT = 2_000;
const MAX_ARRAY = 10_000;
const MAX_STRING = 100_000;
const MAX_SERVERS = 512;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const byteLen = (s) => {
    let n = 0;
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        n += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
    }
    return n;
};
/** Deep-sanitize parsed JSON: caps + prototype-pollution guard. */
function sanitize(value, diag, depth = 0, state = { nodes: 0 }) {
    if (++state.nodes > MAX_NODES) {
        if (state.nodes === MAX_NODES + 1)
            diag.push({ severity: "warning", code: "node-cap", message: "Input truncated at node cap" });
        return null;
    }
    if (depth > MAX_DEPTH) {
        diag.push({ severity: "warning", code: "depth-cap", message: "Nested value truncated at depth cap" });
        return null;
    }
    if (typeof value === "string")
        return value.length > MAX_STRING ? value.slice(0, MAX_STRING) : value;
    if (Array.isArray(value)) {
        return value.slice(0, MAX_ARRAY).map((v) => sanitize(v, diag, depth + 1, state));
    }
    if (value !== null && typeof value === "object") {
        const out = Object.create(null);
        let count = 0;
        for (const [k, v] of Object.entries(value)) {
            if (DANGEROUS_KEYS.has(k)) {
                diag.push({ severity: "warning", code: "dangerous-key", message: "Dangerous object key dropped" });
                continue;
            }
            if (++count > MAX_KEYS_PER_OBJECT) {
                diag.push({ severity: "warning", code: "key-cap", message: "Object truncated at key cap" });
                break;
            }
            out[k.slice(0, 512)] = sanitize(v, diag, depth + 1, state);
        }
        return out;
    }
    return value;
}
/** Strip JSONC comments + trailing commas, string-aware. */
function stripJsonc(text) {
    let out = "";
    let inStr = false;
    for (let i = 0; i < text.length; i++) {
        const c = text[i], next = text[i + 1];
        if (inStr) {
            out += c;
            if (c === "\\") {
                out += next ?? "";
                i++;
            }
            else if (c === '"')
                inStr = false;
            continue;
        }
        if (c === '"') {
            inStr = true;
            out += c;
            continue;
        }
        if (c === "/" && next === "/") {
            while (i < text.length && text[i] !== "\n")
                i++;
            out += "\n";
            continue;
        }
        if (c === "/" && next === "*") {
            i += 2;
            while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
                if (text[i] === "\n")
                    out += "\n";
                i++;
            }
            i++;
            continue;
        }
        out += c;
    }
    // Trailing commas (outside strings only matters approximately; re-scan).
    let res = "";
    inStr = false;
    for (let i = 0; i < out.length; i++) {
        const c = out[i];
        if (inStr) {
            res += c;
            if (c === "\\") {
                res += out[i + 1] ?? "";
                i++;
            }
            else if (c === '"')
                inStr = false;
            continue;
        }
        if (c === '"') {
            inStr = true;
            res += c;
            continue;
        }
        if (c === ",") {
            let j = i + 1;
            while (j < out.length && /\s/.test(out[j]))
                j++;
            if (out[j] === "}" || out[j] === "]")
                continue;
        }
        res += c;
    }
    return res;
}
function lineCol(text, pos) {
    let line = 1, col = 1;
    for (let i = 0; i < Math.min(pos, text.length); i++) {
        if (text[i] === "\n") {
            line++;
            col = 1;
        }
        else
            col++;
    }
    return { line, column: col };
}
function parseJson(text, diag) {
    try {
        return JSON.parse(stripJsonc(text.replace(/^﻿/, "")));
    }
    catch (e) {
        const msg = e instanceof Error ? e.message : "";
        const m = /position (\d+)/i.exec(msg);
        const pos = m ? Number(m[1]) : 0;
        const { line, column } = lineCol(text, pos);
        // Never echo the parser's token snippet: it can contain secrets.
        diag.push({ severity: "error", code: "invalid-json", message: "Invalid JSON", line, column });
        return undefined;
    }
}
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
/** Normalize one server entry (stdio / http / sse variants) to core shape. */
function normalizeServer(raw) {
    if (!isObj(raw))
        return null;
    const out = Object.create(null);
    for (const [k, v] of Object.entries(raw))
        if (!DANGEROUS_KEYS.has(k))
            out[k] = v;
    // VS Code / generic variants: serverUrl/endpoint -> url, envVars handled by core.
    if (typeof out.url !== "string") {
        for (const k of ["serverUrl", "endpoint", "href"]) {
            if (typeof out[k] === "string") {
                out.url = out[k];
                break;
            }
        }
    }
    // Command given as array ["npx","-y","pkg"] -> command + args.
    if (Array.isArray(out.command) && out.command.length > 0) {
        const parts = out.command.map(String);
        out.command = parts[0];
        if (!Array.isArray(out.args))
            out.args = parts.slice(1);
    }
    // args given as single string -> split on whitespace (no shell semantics).
    if (typeof out.args === "string")
        out.args = out.args.split(/\s+/).filter(Boolean);
    return out;
}
/**
 * Extract + normalize the server map from any known container shape:
 * {mcpServers}, {servers}, {mcp_servers}, {mcp:{servers}}, array of
 * {name,...}, or a bare server map. Returns null when none found.
 */
export function normalizeServers(config, diag = []) {
    const clean = sanitize(config, diag);
    if (!isObj(clean) && !Array.isArray(clean))
        return null;
    const fromMap = (map) => {
        const out = Object.create(null);
        let n = 0;
        for (const [name, raw] of Object.entries(map)) {
            if (++n > MAX_SERVERS) {
                diag.push({ severity: "warning", code: "server-cap", message: "Server list truncated at cap" });
                break;
            }
            const s = normalizeServer(raw);
            if (s)
                out[name.slice(0, 256)] = s;
        }
        return Object.keys(out).length ? out : null;
    };
    if (Array.isArray(clean)) {
        const map = Object.create(null);
        clean.forEach((entry, i) => {
            if (isObj(entry))
                map[typeof entry.name === "string" ? entry.name : `server-${i}`] = entry;
        });
        return fromMap(map);
    }
    for (const key of ["mcpServers", "servers", "mcp_servers", "mcp-servers"]) {
        if (isObj(clean[key]))
            return fromMap(clean[key]);
        if (Array.isArray(clean[key]))
            return normalizeServers(clean[key], diag);
    }
    if (isObj(clean.mcp)) {
        const inner = normalizeServers(clean.mcp, diag);
        if (inner)
            return inner;
    }
    // Bare map: every value looks like a server (command or url present).
    const values = Object.values(clean);
    if (values.length && values.every((v) => isObj(v) && ("command" in v || "url" in v || "serverUrl" in v))) {
        return fromMap(clean);
    }
    // Single bare server object.
    if ("command" in clean || "url" in clean)
        return fromMap({ server: clean });
    return null;
}
/** YAML frontmatter subset: scalars, inline/block lists, one nested level. No deps. */
export function parseFrontmatter(text) {
    const m = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*\r?\n?/.exec(text);
    if (!m)
        return { meta: {}, body: text, hasFrontmatter: false };
    const meta = Object.create(null);
    const lines = m[1].split(/\r?\n/).slice(0, 500);
    let currentKey = null;
    const scalar = (raw) => {
        const v = raw.trim().replace(/^["']|["']$/g, "");
        if (v === "true")
            return true;
        if (v === "false")
            return false;
        if (v === "null" || v === "~")
            return null;
        if (/^-?\d+(\.\d+)?$/.test(v))
            return Number(v);
        if (v.startsWith("[") && v.endsWith("]")) {
            return v.slice(1, -1).split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean).slice(0, 200);
        }
        return v.slice(0, 4096);
    };
    for (const line of lines) {
        if (!line.trim() || line.trim().startsWith("#"))
            continue;
        const item = /^\s+-\s+(.*)$/.exec(line);
        if (item && currentKey) {
            const cur = meta[currentKey];
            if (Array.isArray(cur)) {
                if (cur.length < 200)
                    cur.push(scalar(item[1]));
            }
            else
                meta[currentKey] = [scalar(item[1])];
            continue;
        }
        const nested = /^\s+([\w.-]+):\s*(.*)$/.exec(line);
        if (nested && currentKey && isObj(meta[currentKey])) {
            if (!DANGEROUS_KEYS.has(nested[1]))
                meta[currentKey][nested[1]] = scalar(nested[2]);
            continue;
        }
        const kv = /^([\w.-]+):\s*(.*)$/.exec(line);
        if (!kv || DANGEROUS_KEYS.has(kv[1]))
            continue;
        currentKey = kv[1];
        meta[currentKey] = kv[2].trim() === "" ? Object.create(null) : scalar(kv[2]);
    }
    for (const k of Object.keys(meta)) {
        if (isObj(meta[k]) && Object.keys(meta[k]).length === 0)
            meta[k] = [];
    }
    return { meta, body: text.slice(m[0].length), hasFrontmatter: true };
}
/** Fenced ```json blocks in markdown containing MCP server maps.
 *  ALL blocks merge; name collisions surface as diagnostics (first wins). */
function embeddedConfig(text, diag) {
    const merged = Object.create(null);
    const provenance = Object.create(null);
    let count = 0;
    for (const b of text.matchAll(/```(?:json|jsonc)?[ \t]*\r?\n([\s\S]*?)```/g)) {
        if (++count > 50)
            break;
        const inner = [];
        const parsed = parseJson(b[1], inner);
        if (parsed === undefined)
            continue;
        const servers = normalizeServers(parsed, diag);
        if (!servers)
            continue;
        const blockOffset = b.index ?? 0;
        for (const [name, cfg] of Object.entries(servers)) {
            if (name in merged) {
                const { line, column } = lineCol(text, blockOffset);
                diag.push({ severity: "warning", code: "server-collision",
                    message: "Server defined in multiple fenced blocks; first definition kept", line, column });
                continue;
            }
            merged[name] = cfg;
            const at = text.indexOf(JSON.stringify(name), blockOffset);
            if (at >= 0) {
                const { line, column } = lineCol(text, at);
                provenance[name] = { line, column, offset: at, block: `fenced-${count}` };
            }
        }
    }
    return { servers: Object.keys(merged).length ? merged : null, provenance };
}
/** Duplicate object keys in JSON/JSONC (JSON.parse would shadow silently).
 *  Diagnostics carry line/column only, never key contents. */
function duplicateKeys(text, diag) {
    const stack = [];
    let i = 0;
    while (i < text.length) {
        const c = text[i];
        if (c === "/" && text[i + 1] === "/") {
            while (i < text.length && text[i] !== "\n")
                i++;
            continue;
        }
        if (c === "/" && text[i + 1] === "*") {
            i += 2;
            while (i < text.length && !(text[i] === "*" && text[i + 1] === "/"))
                i++;
            i += 2;
            continue;
        }
        if (c === "{") {
            stack.push(new Set());
            i++;
            continue;
        }
        if (c === "[") {
            stack.push(null);
            i++;
            continue;
        }
        if (c === "}" || c === "]") {
            stack.pop();
            i++;
            continue;
        }
        if (c === '"') {
            const at = i;
            let str = "";
            i++;
            while (i < text.length && text[i] !== '"') {
                if (text[i] === "\\") {
                    str += text[i + 1] ?? "";
                    i += 2;
                }
                else {
                    str += text[i];
                    i++;
                }
            }
            i++;
            while (i < text.length && /\s/.test(text[i]))
                i++;
            const top = stack[stack.length - 1];
            if (text[i] === ":" && top) {
                if (top.has(str)) {
                    const { line, column } = lineCol(text, at);
                    diag.push({ severity: "warning", code: "duplicate-key",
                        message: "Duplicate object key; later value shadows earlier in JSON.parse", line, column });
                }
                else
                    top.add(str);
            }
            continue;
        }
        i++;
    }
}
/** Locate each server name's definition site for provenance citations. */
function serverProvenance(text, names) {
    const out = Object.create(null);
    for (const name of names) {
        const at = text.indexOf(JSON.stringify(name));
        if (at < 0)
            continue;
        const { line, column } = lineCol(text, at);
        out[name] = { line, column, offset: at };
    }
    return out;
}
export function detectFormat(text, filename) {
    const name = (filename ?? "").replace(/\\/g, "/").toLowerCase();
    const base = name.split("/").pop() ?? "";
    if (base === ".mcp.json" || base === "mcp.json" || base === "claude_desktop_config.json")
        return "mcp-json";
    if (base === "claude.md")
        return "claude-md";
    if (base === "agents.md")
        return "agents-md";
    if (base === "skill.md")
        return "skill-md";
    if (base === ".cursorrules")
        return "cursorrules";
    if (base.endsWith(".mdc") || name.includes(".cursor/rules/"))
        return "cursor-mdc";
    if (base.endsWith(".json") || base.endsWith(".jsonc"))
        return "json";
    if (base.endsWith(".md") || base.endsWith(".markdown"))
        return "markdown";
    const head = text.replace(/^﻿/, "").trimStart();
    if (head.startsWith("{") || head.startsWith("[")) {
        return /"(mcpServers|mcp_servers|servers)"\s*:/.test(head.slice(0, 8192)) ? "mcp-json" : "json";
    }
    if (/^---[ \t]*\r?\n[\s\S]{0,4096}?\b(name|description|allowed-tools|globs|alwaysApply)\s*:/.test(head)) {
        return /\bglobs\s*:|alwaysApply\s*:/.test(head.slice(0, 4096)) ? "cursor-mdc" : "skill-md";
    }
    if (head.startsWith("#") || /\n#{1,6}\s/.test(head.slice(0, 8192)))
        return "markdown";
    return "unknown";
}
const FILE_TYPE = {
    "mcp-json": "mcp.json", "claude-md": "CLAUDE.md", "agents-md": "AGENTS.md",
    "skill-md": "SKILL.md", "cursorrules": ".cursorrules", "cursor-mdc": ".cursor/rules/rule.mdc",
};
export function parseInput(text, options = {}) {
    const diag = [];
    const max = options.maxBytes ?? MAX_INPUT_BYTES;
    if (typeof text !== "string" || byteLen(text) > max) {
        diag.push({ severity: "error", code: "input-too-large", message: `Input exceeds ${max} byte cap` });
        return { format: "unknown", input: {}, meta: {}, diagnostics: diag, provenance: {}, ok: false };
    }
    const clean = text.replace(/\0/g, "");
    if (clean.length !== text.length)
        diag.push({ severity: "warning", code: "nul-bytes", message: "NUL bytes stripped" });
    const format = detectFormat(clean, options.filename);
    const fileType = FILE_TYPE[format];
    if (format === "mcp-json" || format === "json") {
        duplicateKeys(clean, diag);
        const parsed = parseJson(clean, diag);
        if (parsed === undefined)
            return { format, input: { fileType }, meta: {}, diagnostics: diag, provenance: {}, ok: false };
        const servers = normalizeServers(parsed, diag);
        if (!servers) {
            diag.push({ severity: "warning", code: "no-servers", message: "No MCP server map found in JSON" });
            // Still hand the sanitized config to core; rulefile empty.
            return { format, input: { config: sanitize(parsed, diag), fileType }, meta: {}, diagnostics: diag, provenance: {}, ok: true };
        }
        return { format, input: { config: { mcpServers: servers }, fileType }, meta: {}, diagnostics: diag, provenance: serverProvenance(clean, Object.keys(servers)), ok: true };
    }
    // Markdown-family rulefiles: frontmatter -> meta, embedded MCP JSON -> config,
    // full text stays the rulefile so core text rules see exactly what shipped.
    const { meta, hasFrontmatter } = parseFrontmatter(clean);
    if (!hasFrontmatter && /^---[ \t]*\r?\n/.test(clean)) {
        // Malformed/unterminated frontmatter: body + embedded config still yield.
        diag.push({ severity: "warning", code: "malformed-frontmatter",
            message: "Frontmatter not terminated; body treated as rulefile", line: 1, column: 1 });
    }
    else if ((format === "skill-md" || format === "cursor-mdc") && !hasFrontmatter) {
        diag.push({ severity: "warning", code: "no-frontmatter", message: "Expected YAML frontmatter, none found" });
    }
    const { servers, provenance } = embeddedConfig(clean, diag);
    const input = { rulefile: clean, fileType };
    if (servers)
        input.config = { mcpServers: servers };
    return { format, input, meta, diagnostics: diag, provenance, ok: true };
}
