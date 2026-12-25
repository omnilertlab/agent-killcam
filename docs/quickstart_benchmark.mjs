#!/usr/bin/env node
// Official-quickstart benchmark (Phase 28).
// Entries are the primary copy-paste server examples transcribed from
// official documentation pages fetched 2026-12-24. Each entry is run
// through the same parser + core analyzer as the corpus scan.
// Aggregate output only: no vendor is labelled compromised; a Tier 2
// result here means "mutable-default as written in the example".
import { parseInput } from "../packages/parsers/dist/parse.js";
import { analyze } from "../packages/core/dist/index.js";
import { writeFileSync } from "node:fs";

const FETCHED = "2026-12-24";
const ENTRIES = [
  {
    source: "Model Context Protocol docs — Connect to local MCP servers",
    url: "https://modelcontextprotocol.io/docs/draft/develop/connect-local-servers",
    kind: "local stdio, exact pin",
    server: "filesystem", fields: { args: ["-y", "@modelcontextprotocol/server-filesystem@2.4.1", "/Users/username/Desktop"], command: "npx" },
  },
  {
    source: "Claude Code docs — MCP quickstart (hosted example)",
    url: "https://code.claude.com/docs/en/mcp-quickstart",
    kind: "remote https",
    server: "claude-code-docs", fields: { url: "https://code.claude.com/docs/mcp", type: "http" },
  },
  {
    source: "Claude Code docs — MCP quickstart (local example)",
    url: "https://code.claude.com/docs/en/mcp-quickstart",
    kind: "local stdio, floating tag",
    server: "playwright", fields: { args: ["-y", "@playwright/mcp@latest"], command: "npx" },
  },
  {
    source: "VS Code docs — MCP configuration reference (portable local example)",
    url: "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
    kind: "local stdio, floating tag, tools wildcard (availability, not approval)",
    server: "playwright", fields: { tools: ["*"], args: ["-y", "@playwright/mcp@latest"], command: "npx", type: "stdio" },
  },
  {
    source: "VS Code docs — MCP configuration reference (portable HTTP example)",
    url: "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
    kind: "remote https, tools wildcard (availability, not approval)",
    server: "context7", fields: { tools: ["*"], url: "https://mcp.context7.com/mcp", type: "http" },
  },
  {
    source: "Cursor guide — MCP for coding agents (local template)",
    url: "https://cursor.com/guides/coding-agent-mcp",
    kind: "local stdio template, unpinned placeholder package",
    server: "server-name", fields: { env: { API_KEY: "value" }, args: ["-y", "mcp-server"], command: "npx" },
  },
  {
    source: "Cursor guide — MCP for coding agents (remote template)",
    url: "https://cursor.com/guides/coding-agent-mcp",
    kind: "remote template, loopback http",
    server: "server-name", fields: { headers: { API_KEY: "value" }, url: "http://localhost:3000/mcp" },
  },
  {
    source: "OpenAI Developers — Docs MCP quickstart",
    url: "https://developers.openai.com/learn/docs-mcp",
    kind: "remote https",
    server: "openaiDeveloperDocs", fields: { url: "https://developers.openai.com/mcp" },
  },
];

const results = ENTRIES.map((e) => {
  const config = { mcpServers: { [e.server]: e.fields } };
  const parsed = parseInput(JSON.stringify(config), { filename: "mcp.json" });
  const r = analyze(parsed.input);
  return {
    source: e.source, url: e.url, kind: e.kind, fetched: FETCHED,
    tier: r.tier, rules: [...new Set(r.findings.map((f) => f.rule))].sort(),
    trifecta_capable: Boolean(r.flags?.trifectaCapable ?? r.trifectaCapable),
  };
});

const agg = {
  fetched: FETCHED,
  definition: "Primary copy-paste server examples from official protocol/client documentation pages; one entry per distinct example server; duplicates of the same example on one page counted once.",
  entries: results.length,
  sources: new Set(results.map((r) => r.url)).size,
  tier_counts: {},
  rule_counts: {},
  results,
};
for (const r of results) {
  agg.tier_counts[r.tier] = (agg.tier_counts[r.tier] || 0) + 1;
  for (const rule of r.rules) agg.rule_counts[rule] = (agg.rule_counts[rule] || 0) + 1;
}
writeFileSync(new URL("./quickstart-benchmark.json", import.meta.url),
  JSON.stringify(agg, null, 2) + "\n");
console.log(JSON.stringify({ entries: agg.entries, sources: agg.sources,
  tier_counts: agg.tier_counts, rule_counts: agg.rule_counts,
  results: results.map((r) => [r.source, r.tier, r.rules]) }, null, 2));
