# @agent-killcam/core

Browser-safe pure TypeScript rule engine. Zero runtime dependencies, zero
Node/DOM APIs, no network access. Dangling-package knowledge is injected
through `RegistryLookup` / `AsyncRegistryLookup`; without a registry the
core never claims a package is dangling.

Rules port the Phase 4 analyzer exactly, including precision fixes
(local-bin runners, broad-env threshold, version-check exclusion,
doc-mention wildcard exclusion, identity-only trifecta legs).
Trifecta-capable with unknown approval is a tier-3 finding plus the
`trifectaCapable` flag — never Tier 1.

```ts
import { analyze } from "@agent-killcam/core";
const result = analyze({ config, rulefile }, { registry });
```

Build: `npm run build` · Typecheck: `npm run typecheck` · Test: `npm test`

## Attack graph (Phase 11)

`compileGraph(input, { registry, provenance, diagnostics })` builds a
deterministic capability graph (untrusted sources, agent, tools, secret
key-names, external sink) reusing core leg/approval semantics.
`compilePaths(graph)` compiles the shortest exfil path (untrusted trigger
+ secret-to-sink) and supply-chain path. Classification is `zero-click`
only with explicit auto-approval evidence on every invoked tool; absent
evidence stays `approval-unknown`. `proveFix(input, fix)` proves whether
`egress-allowlist` / `remove-wildcard` / `pin-packages` breaks or
downgrades the paths — pinning honestly does not break exfil paths.

## Drift / rug-pull / remote-import (Phase 12)

`pinManifest(tools)` hashes the canonical tool manifest (SHA-256, same
canonical bytes as the honeypot Python pin); `verifyManifestPin` refuses a
mutated toolset before any tool call. `diffManifests` reports
added/removed/changed tools, schema widening, and description-injection
pattern ids (evidence is pattern ids, never description text).
`simulateRugPull(before, after)` returns accept/refuse with reasons.
`detectDrift(input, { provenance, manifestBefore, manifestAfter, pin })`
unifies floating refs across runners (npm-family, uvx, pipx, go, deno,
docker tag/digest, git), SKILL.md/rulefile remote imports (mutable vs
commit/version-pinned, obfuscation-flagged), and manifest drift, carrying
approval state and sourceRef provenance through. Pinning detects toolset
change; it does not break a capability exfil path.

## Deterministic --fix engine (Phase 13)

`fixInput(input, { registry, pinnedVersions, egressAllowlist,
manifestBefore, manifestAfter, manifestPin, approveRepin })` returns the
fixed input (caller input never mutated), per-finding changes with
provenance, manual actions, a redacted unified diff, and before/after
analysis + compiled paths. Transforms: exact placeholder pins for
floating refs across runners (npm-family, uvx/pipx/uv, go, deno, docker
digest, git SHA) recorded as provenance `unknown` — they never bless
current upstream; caller-supplied exact versions are recorded as
`caller-supplied`. Wildcard auto-approval becomes an explicit empty
allowlist, plaintext secret env becomes a `${VAR}` reference, broad env
passthrough narrows, `http://` endpoints upgrade to `https://`,
curl-pipe-shell and mutable remote imports become pinned/vendored
instructions, dangling/broken-scoped servers are removed, and
trifecta-capable configs get approval gating + exact-origin egress
allowlist so the compiled exfil path breaks. Placeholder pins,
checksums, vendored paths and the placeholder egress origin are NOT
silently clean: the analyzer emits an `unresolved_placeholder_pin`
tier-2 diagnostic until a human supplies a real immutable value, and
caller-supplied ranges/tags/`latest`/placeholder values are rejected
with a manual action. curl-pipe-shell becomes temp-file download,
fail-closed SHA-256 verify (`sha256sum -c - || exit 1`), then execute;
mutable imports become traversal-sanitized `vendor/UNRESOLVED/...`
paths. `fix(fix(x)) == fix(x)` (second pass: no changes, empty diff),
including multi-finding overlapping edits. The diff is display-only
(`diffDisplayOnly: true`; bounded/truncated on huge inputs, every line
including unchanged context redacted) — the fixed `input` is the
applyable content. Secret values and injected description text never
appear in changes, notes or the diff. A drifted, rug-pulled or
injection-flagged tool manifest is never auto-repinned: issuing any
pin requires an explicit `approveRepin: { target, reason, priorHash,
expectedHash }` object (boolean/blanket-pattern approvals refused,
pattern compared literally, never compiled), otherwise the repin
decision is `refused` with pattern-id reasons.

## Wire-trace replay synthesizer (Phase 14)

`synthesizeReplay(input, options)` compiles the capability graph, applies
the Phase 13 fix engine, and synthesizes the deterministic JSON-RPC wire
trace pair the honeypot would produce: vulnerable (47-byte synthetic
canary reaches the sink) vs fixed (identical payload blocked 0 B, benign
control 14 B / HTTP 200 first). Every event carries the
`SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY` watermark and
`agent_mode: "deterministic_replay"`; `t_ms` is a fixed deterministic
schedule (no wall clock), so identical input yields a byte-identical
trace. Approval classification comes from the graph — `zero-click` only
with explicit auto-approval evidence, `approval-unknown` labelled as
such and never upgraded. Counter semantics: the fixed replay resets the
live counter to 0 B at replay start; the vulnerable 47 B survives only
as a struck prior-run reference. Only synthetic canary/benign payloads
appear; secret values and rulefile text are never copied in. If the fix
does not break the compiled path, the fixed trace honestly shows the
canary still landing. `validateTrace` / `validateReplayPair` check
watermark, seq, monotonic `t_ms`, matched JSON-RPC ids, sink-byte
consistency and canary-only payloads.
