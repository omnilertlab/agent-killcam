/**
 * Universal agent-config / rulefile parsers.
 *
 * Normalization ONLY: every format becomes the core IR (AnalyzeInput).
 * No rule/tier logic lives here, and diagnostics never echo raw input
 * tokens (no secret values, no line contents) — only format, code,
 * and line/column numbers.
 */
import type { AnalyzeInput, McpServerConfig } from "@agent-killcam/core";
export type InputFormat = "mcp-json" | "claude-md" | "agents-md" | "skill-md" | "cursorrules" | "cursor-mdc" | "json" | "markdown" | "unknown";
export interface Diagnostic {
    severity: "error" | "warning";
    code: string;
    message: string;
    line?: number;
    column?: number;
}
export interface SourceRef {
    line: number;
    column: number;
    offset: number;
    block?: string;
}
export interface ParsedInput {
    /** Per-server source provenance for graph edge citations. */
    provenance: Record<string, SourceRef>;
    format: InputFormat;
    /** Core IR. Feed straight into core analyze(). */
    input: AnalyzeInput;
    /** Frontmatter metadata (SKILL.md / .mdc), sanitized. */
    meta: Record<string, unknown>;
    diagnostics: Diagnostic[];
    ok: boolean;
}
export interface ParseOptions {
    /** Original filename/path hint, e.g. ".cursor/rules/x.mdc". */
    filename?: string;
    maxBytes?: number;
}
export declare const MAX_INPUT_BYTES = 1000000;
/**
 * Extract + normalize the server map from any known container shape:
 * {mcpServers}, {servers}, {mcp_servers}, {mcp:{servers}}, array of
 * {name,...}, or a bare server map. Returns null when none found.
 */
export declare function normalizeServers(config: unknown, diag?: Diagnostic[]): Record<string, McpServerConfig> | null;
/** YAML frontmatter subset: scalars, inline/block lists, one nested level. No deps. */
export declare function parseFrontmatter(text: string): {
    meta: Record<string, unknown>;
    body: string;
    hasFrontmatter: boolean;
};
export declare function detectFormat(text: string, filename?: string): InputFormat;
export declare function parseInput(text: string, options?: ParseOptions): ParsedInput;
