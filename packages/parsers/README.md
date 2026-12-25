# @agent-killcam/parsers

Universal agent-config and rulefile parsers. Normalization only: every
format becomes the `@agent-killcam/core` IR (`AnalyzeInput`). No rule or
tier logic lives here, and diagnostics never echo raw input tokens.

Formats: `.mcp.json` / `mcp.json` (mcpServers / servers / mcp_servers /
nested `mcp` / array / bare-map variants, JSONC comments + trailing
commas), `CLAUDE.md`, `AGENTS.md`, `SKILL.md` (YAML frontmatter subset,
no deps), `.cursorrules`, `.cursor/rules/*.mdc`, generic JSON/markdown
paste auto-detect. Embedded fenced MCP JSON in markdown is extracted.

Hostile-input safe: 1 MB input cap, depth/node/key/array/string/server
caps, `__proto__`/`constructor`/`prototype` keys dropped, NUL stripped,
malformed JSON reported with line/column and no token echo.

Zero runtime dependencies. Build: `tsc -p tsconfig.json`.
Test: `node --test test/parsers.test.mjs`.
