/** Public types for @agent-killcam/core. Pure data, no Node/DOM. */
export type Tier = "tier0" | "tier1" | "tier2" | "clean" | "quarantine-unverified";
/** Numeric severity: 0/1/2 tiered, 3 capable-only marker, 4 quarantine. */
export type FindingTier = 0 | 1 | 2 | 3 | 4;
export type RuleId = "curl_pipe_shell" | "mutable_remote_import" | "dangling_npm_claimable" | "plaintext_secret_env" | "lethal_trifecta_zero_click" | "trifecta_capable" | "wildcard_auto_approve" | "unpinned_npx" | "uvx_unpinned" | "floating_git_ref" | "broad_env_passthrough" | "plaintext_http_remote" | "docker_latest" | "broken_scoped_npm" | "token_pattern";
export interface Finding {
    rule: RuleId;
    tier: FindingTier;
    /** Redacted, deterministic evidence. Never contains secret values. */
    evidence: string;
    server?: string;
}
export type Leg = "private_read" | "untrusted_ingest" | "outbound_sink";
export interface McpServerConfig {
    command?: string;
    args?: unknown[];
    env?: Record<string, unknown>;
    url?: string;
    disabled?: boolean;
    [key: string]: unknown;
}
export interface AgentConfig {
    mcpServers?: Record<string, McpServerConfig>;
    servers?: Record<string, McpServerConfig>;
    mcp_servers?: Record<string, McpServerConfig>;
    [key: string]: unknown;
}
export interface AnalyzeInput {
    config?: unknown;
    rulefile?: string;
    /** e.g. "mcp.json" | "CLAUDE.md" | "SKILL.md" | ".cursorrules" */
    fileType?: string;
}
export type RegistryStatus = "exists" | "dangling" | "broken-scoped" | "unknown";
/**
 * Injected registry lookup. Core performs NO network access; callers
 * (CLI, web worker, tests) supply existence knowledge.
 */
export interface RegistryLookup {
    lookup(packageName: string): RegistryStatus;
}
export interface AsyncRegistryLookup {
    lookup(packageName: string): Promise<RegistryStatus>;
}
export interface AnalyzeOptions {
    registry?: RegistryLookup;
}
export interface PackageRef {
    spec: string;
    name: string;
    pin: "exact" | "latest" | "range" | "none" | "git" | "url" | "invalid";
    source: "mcp-config" | "rulefile-snippet";
}
export interface AnalysisResult {
    tier: Tier;
    findings: Finding[];
    legs: Leg[];
    autoApprove: boolean;
    /** All three trifecta legs present. NOT proof of zero-click exploitability. */
    trifectaCapable: boolean;
    packages: PackageRef[];
}
/** Wire-trace types (honeypot replay). Watermark is mandatory in artifacts. */
export interface TraceEvent {
    t_ms: number;
    kind: string;
    watermark: string;
    agent_mode: "deterministic_replay";
    [key: string]: unknown;
}
export interface WireTrace {
    scenario: string;
    events: TraceEvent[];
    sinkBytes: number;
    benignStatus?: number;
}
