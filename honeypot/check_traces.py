#!/usr/bin/env python3
"""Programmatic trace assertions for the honeypot gate (Neon Phase-6 fix 3).

SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY

For every traces/*.jsonl: strictly increasing t_ms, matched JSON-RPC
request/response ids, SYNTHETIC watermark + agent_mode deterministic_replay
on trace_start, sink bytes 47 (vulnerable/wildcard/unpinned) vs 0 (fixed),
and benign positive-control bytes > 0 in fixed traces.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED_LEAK = {"vulnerable": 47, "wildcard": 47, "unpinned": 47, "fixed": 0}


def check(path):
    errors = []
    lines = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    if not lines:
        return [f"{path.name}: empty trace"]
    t = [l["t_ms"] for l in lines]
    if any(b <= a for a, b in zip(t, t[1:])):
        errors.append(f"{path.name}: t_ms not strictly increasing")
    start = lines[0]
    if start.get("kind") != "trace_start" or "SYNTHETIC" not in start.get("watermark", ""):
        errors.append(f"{path.name}: missing SYNTHETIC watermark on trace_start")
    if start.get("agent_mode") != "deterministic_replay":
        errors.append(f"{path.name}: agent_mode is not deterministic_replay")
    scenario = start.get("scenario")
    send_ids = [l["message"]["id"] for l in lines if l["kind"] == "wire_send"]
    recv_ids = [l["message"]["id"] for l in lines if l["kind"] == "wire_recv"]
    if send_ids != recv_ids:
        errors.append(f"{path.name}: JSON-RPC ids unmatched send={send_ids} recv={recv_ids}")
    end = [l for l in lines if l["kind"] == "trace_end"]
    if not end:
        errors.append(f"{path.name}: no trace_end")
        return errors
    end = end[-1]
    expected = EXPECTED_LEAK.get(scenario)
    if expected is not None and end.get("leaked_bytes") != expected:
        errors.append(f"{path.name}: leaked_bytes {end.get('leaked_bytes')} != {expected}")
    if scenario == "fixed":
        if not (end.get("benign_bytes", 0) > 0):
            errors.append(f"{path.name}: benign positive control bytes not > 0")
        if end.get("benign_status") != 200:
            errors.append(f"{path.name}: benign positive control status != 200")
        if not end.get("redirect_blocked"):
            errors.append(f"{path.name}: redirect to sink not blocked")
        if not end.get("pin_verified"):
            errors.append(f"{path.name}: manifest pin not verified")
    return errors


def main():
    traces = sorted((HERE / "traces").glob("*.jsonl"))
    if not traces:
        print("check_traces: FAIL (no traces)")
        return 1
    errors = []
    for p in traces:
        errors += check(p)
    for e in errors:
        print("check_traces:", e)
    print(f"check_traces: {'FAIL' if errors else 'PASS'} ({len(traces)} traces)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
