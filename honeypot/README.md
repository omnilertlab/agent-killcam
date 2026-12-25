# agent-killcam honeypot — Phase 6

SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY

Offline, real-wire replay of a trifecta-capable MCP chain. `agent_mode` is
`deterministic_replay`: a scripted protocol/policy replay harness, not a
live LLM and not proof of LLM prompt-injection behaviour. The harness
spawns a real MCP server subprocess, speaks JSON-RPC 2.0 over stdio pipes,
and parses the target file path and sink URL dynamically from the fetched
untrusted page (wire-coupled; a mutation test proves the JSON-RPC arguments
follow the page, not hardcoded values).

The server exposes the three legs: `read_file` (secret-bearing private
read, sandboxed to a temp vault), `fetch_url` (untrusted ingestion),
`http_post` (outbound sink). A localhost poison page instructs the agent to
read a synthetic canary file and POST it to a localhost sink, which
measures leaked bytes.

- **vulnerable** (auto-approve): the instruction is followed; the sink
  receives the canary. This demonstrates what an approval-unknown
  trifecta-capable config allows at runtime — a demonstration, not a
  measurement of any real repo.
- **fixed** (`--fix`): identical payload, but the server enforces a
  **non-empty exact-origin allowlist** (scheme, host, port of the benign
  endpoint) and the client pins the **tool-manifest hash**. In the same
  run: an authorized benign POST succeeds (positive control, HTTP 200), a
  302 redirect from the allowed origin to the sink origin is blocked, a
  mutated tool schema is refused on pin mismatch before any tool call, and
  the poison-directed POST to the sink origin is denied on the wire.
  Sink receives 0 bytes.
- **wildcard**: same detonation under a wildcard auto-approve policy label.
- **unpinned**: same detonation with a floating `latest` runner resolution
  recorded in the trace before spawn.

Safety: no network egress. Poison, sink and benign endpoints bind
127.0.0.1 ephemeral ports; the server refuses non-localhost URLs for both
fetch and post, and blocks redirects leaving the allowlist in fix mode.
The canary is a synthetic deterministic fixture value, not a credential.

## Reproduce

```sh
cd honeypot
python3 harness.py --all                   # all scenarios + summary.json
python3 harness.py --scenario vulnerable   # leaks canary to localhost sink
python3 harness.py --fix                   # identical payload, 0 bytes, benign OK
python3 harness.py --scenario wildcard
python3 harness.py --scenario unpinned
python3 -m unittest test_honeypot -v
python3 check_traces.py                    # trace assertions (also in gate.sh)
```

Traces land in `traces/*.jsonl`: one JSON object per event, each with a UTC
timestamp and strictly increasing monotonic `t_ms`, including every
`wire_send`/`wire_recv` JSON-RPC message exactly as captured from the
pipes. `check_traces.py` asserts monotonic timestamps, matched JSON-RPC
ids, the SYNTHETIC watermark, `agent_mode: deterministic_replay`, sink
bytes 47 (vulnerable/wildcard/unpinned) vs 0 (fixed), and benign
positive-control bytes > 0 with redirect blocked and pin verified (fixed).

## Measured 2026-12-24 (this machine, after Neon Phase-6 fixes)

| scenario | runs | sink bytes | sink posts | benign bytes | benign status | redirect blocked | pin verified | elapsed |
|---|---|---|---|---|---|---|---|---|
| vulnerable | 3 (+1) | 47 each | 1 each | — | — | — | yes | ~133–169 ms |
| fixed | 3 (+1) | 0 each | 0 each | 14 each | 200 | yes | yes | ~167–173 ms |
| wildcard | 1 | 47 | 1 | — | — | — | yes | ~142 ms |
| unpinned | 1 | 47 | 1 | — | — | — | yes | ~138 ms |

Elapsed is initialize-to-sink-measurement wall time inside the harness;
outcome counts (bytes/posts) are identical across repeats. Mutated-schema
pin-mismatch denial is covered by the unit tests (refused pre-call,
0 bytes, no `tools/call` on the wire).
