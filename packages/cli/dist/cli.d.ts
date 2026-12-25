#!/usr/bin/env node
import { countsFromFindings, type AnalysisResult, type CompiledPath } from "../../core/dist/index.js";
import { type ParsedInput } from "../../parsers/dist/index.js";
export declare const VERSION = "0.1.0";
export declare const EXIT: {
    readonly clean: 0;
    readonly tier2: 1;
    readonly tier01: 2;
    readonly error: 3;
};
/**
 * Strip terminal escape/control sequences from untrusted strings so
 * scanned content (server names, paths, evidence, diffs) cannot forge
 * or clear the replay watermark, move the cursor, or set titles via
 * CSI/OSC/DCS/APC sequences. Applied in colour and NO_COLOR modes.
 * Also neutralises the watermark literal inside untrusted text.
 */
export declare function sanitizeTerminal(text: string, keepNewlines?: boolean): string;
/** Deep-sanitize strings for JSON output (diffs, replay, paths):
 *  escape sequences and secret shapes never leave in machine output. */
export declare function sanitizeDeep(value: unknown): unknown;
export interface Truncation {
    path: string;
    reason: "file-cap" | "size-cap" | "depth-cap" | "parse-cap";
    detail: string;
}
export interface CliOptions {
    command: "scan" | "help" | "version";
    paths: string[];
    fix: boolean;
    write: boolean;
    json: boolean;
    sarif: boolean;
    replay: boolean;
    shield: boolean;
    shieldMd: boolean;
    registryOnline: boolean;
    color: boolean;
}
export declare class UsageError extends Error {
}
export declare function parseArgs(argv: string[], env: Record<string, string | undefined>, isTTY: boolean): CliOptions;
export declare const HELP = "agent-killcam 0.1.0 \u2014 replay how untrusted inputs can hijack MCP / rulefile setups.\n\nUsage:\n  npx agent-killcam scan <path|-> [...] [options]\n  npx agent-killcam <path>              (scan is implied)\n\nOptions:\n  --fix               show the deterministic hardened patch (display-only diff)\n  --write             apply the patch in place (requires --fix; not for stdin)\n  --json              machine-readable JSON report\n  --sarif             SARIF 2.1.0 report (for code-scanning upload)\n  --shield            print README shield SVG (honest counts; green\n                      \"0 lethal chains\" only when complete + zero findings)\n  --shield-md         print README markdown snippet (links canonical repo)\n  --replay            terminal replay of the synthetic honeypot trace\n                      (watermark always on; it cannot be disabled)\n  --registry-online   OPT-IN network: check npm registry existence for\n                      dangling-package detection. Default is fully offline\n                      and dangling status stays \"unknown\", never guessed.\n  --no-color          disable ANSI colour (NO_COLOR env also honoured)\n  --help, --version\n\nDirectory scans pick up .mcp.json, mcp.json, CLAUDE.md, AGENTS.md,\nSKILL.md, .cursorrules and .cursor/rules/*.mdc (caps: 512 files,\n1000000 bytes/file, depth 12; symlinks are never followed).\n\nExit codes:\n  0  clean (capable-only tier-3 markers do not fail the scan)\n  1  tier2 findings (mutable-default execution) or truncated scan\n     (a cap was hit; skipped content is reported, never clean)\n  2  tier0/tier1 findings\n  3  usage or IO error\n";
interface FileReport {
    path: string;
    format: string;
    ok: boolean;
    diagnostics: ParsedInput["diagnostics"];
    result: AnalysisResult;
    paths: CompiledPath[];
    registry: "offline-unknown" | "online";
    fix?: {
        changes: unknown[];
        manualActions: unknown[];
        diff: string;
        diffDisplayOnly: true;
        afterTier: string;
        notes: string[];
        afterCounts: ReturnType<typeof countsFromFindings>;
        written: boolean;
    };
    replay?: unknown;
}
/** Collect scan targets. Symlinks are never followed (dir or file).
 *  Hitting a cap records an explicit Truncation; skipped content is
 *  never silently treated as scanned/clean. */
export declare function collectTargets(inputs: string[], cwd: string): {
    targets: string[];
    truncations: Truncation[];
};
/** Read a regular file without following a final-component symlink
 *  (O_NOFOLLOW + fstat on the opened fd, closing the lstat/read race). */
export declare function readFileNoFollow(path: string): {
    text: string;
    size: number;
};
/** Refuse if any existing ancestor component of `path` below `cwd`
 *  (or the whole parent chain when outside cwd) is a symlink. */
export declare function assertNoSymlinkParents(path: string, cwd: string): void;
/** Write via O_NOFOLLOW fd + fstat, after the symlinked-parent check.
 *  Truncates only after the fd is verified to be a regular file. */
export declare function writeFileNoFollow(path: string, data: string, cwd: string): void;
/** Worst-tier precedence 2 > 1 > 0 across all files; a truncated
 *  (incomplete) scan floors the code at 1, never clean 0. */
export declare function exitCodeFor(reports: FileReport[], truncations?: Truncation[]): number;
export declare function toSarif(reports: FileReport[], truncations?: Truncation[]): unknown;
export declare function renderText(reports: FileReport[], opts: CliOptions, truncations?: Truncation[]): string;
interface ReplayLike {
    watermark: string;
    classification: string;
    path: string[];
    vulnerable: {
        sinkBytes: number;
        events: Array<Record<string, unknown>>;
    };
    fixed: {
        sinkBytes: number;
        benignBytes: number;
        benignStatus: number | null;
        blocked: boolean;
        events: Array<Record<string, unknown>>;
    };
    fixBreaksPath: boolean;
}
export declare function renderReplay(pair: ReplayLike, color: boolean): string;
export declare function run(argv: string[], env?: Record<string, string | undefined>, isTTY?: boolean, cwd?: string): Promise<{
    code: number;
    stdout: string;
    stderr: string;
}>;
export {};
