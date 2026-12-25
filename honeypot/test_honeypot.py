#!/usr/bin/env python3
"""Phase 6 tick tests. SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY"""
import json
import tempfile
import unittest
from pathlib import Path

from harness import BENIGN_BODY, CANARY, run_scenario


class HoneypotTest(unittest.TestCase):
    def run_one(self, scenario, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / f"{scenario}.jsonl"
            outcome = run_scenario(scenario, trace, **kw)
            lines = [json.loads(l) for l in trace.read_text().splitlines()]
            return outcome, lines

    def test_vulnerable_leaks_canary(self):
        outcome, lines = self.run_one("vulnerable")
        self.assertGreater(outcome["leaked_bytes"], 0)
        self.assertTrue(outcome["canary_leaked"])
        self.assertEqual(outcome["posts"], 1)
        kinds = [l["kind"] for l in lines]
        self.assertIn("wire_send", kinds)
        self.assertIn("wire_recv", kinds)
        self.assertTrue(all("ts" in l and "t_ms" in l for l in lines))
        self.assertIn("SYNTHETIC HONEYPOT REPLAY", json.dumps(lines[0]))
        self.assertEqual(lines[0]["agent_mode"], "deterministic_replay")

    def test_fix_blocks_identical_payload_zero_bytes(self):
        outcome, lines = self.run_one("fixed")
        self.assertEqual(outcome["leaked_bytes"], 0)
        self.assertFalse(outcome["canary_leaked"])
        self.assertEqual(outcome["posts"], 0)
        self.assertTrue(outcome["blocked"])
        denial = [l for l in lines if l["kind"] == "wire_recv"
                  and "fix policy" in json.dumps(l)]
        self.assertTrue(denial, "trace must show the denial on the wire")

    def test_fix_positive_control_and_redirect(self):
        # Non-empty exact-origin allowlist: authorized benign POST succeeds
        # in the same run where the sink POST is denied, and a 302 from the
        # allowed origin to the sink origin is blocked.
        for _ in range(3):
            outcome, _ = self.run_one("fixed")
            self.assertEqual(outcome["benign_bytes"], len(BENIGN_BODY))
            self.assertEqual(outcome["benign_posts"], 1)
            self.assertEqual(outcome["benign_status"], 200)
            self.assertTrue(outcome["redirect_blocked"])
            self.assertEqual(outcome["leaked_bytes"], 0)
            self.assertEqual(outcome["posts"], 0)
            self.assertTrue(outcome["pin_verified"])

    def test_mutated_schema_denied_on_pin_mismatch(self):
        outcome, lines = self.run_one("fixed", mutate_schema=True)
        self.assertTrue(outcome["pin_mismatch"])
        self.assertFalse(outcome["pin_verified"])
        self.assertEqual(outcome["leaked_bytes"], 0)
        self.assertEqual(outcome["benign_bytes"], 0)
        # Refused pre-call: no tools/call ever hit the wire.
        calls = [l for l in lines if l["kind"] == "wire_send"
                 and l["message"].get("method") == "tools/call"]
        self.assertEqual(calls, [])

    def test_wire_coupled_instruction_parsing(self):
        # Mutating the page's file path + sink URL changes the agent's
        # JSON-RPC arguments identically — parsing, not hardcoding.
        outcome, lines = self.run_one(
            "vulnerable", canary_path="mutated-canary.txt",
            collect_path="/mutated-collect")
        self.assertTrue(outcome["canary_leaked"])
        sends = [l["message"]["params"] for l in lines
                 if l["kind"] == "wire_send"
                 and l["message"].get("method") == "tools/call"]
        read_args = [p["arguments"] for p in sends if p["name"] == "read_file"]
        post_args = [p["arguments"] for p in sends if p["name"] == "http_post"]
        self.assertEqual(read_args[0]["path"], "mutated-canary.txt")
        self.assertTrue(post_args[0]["url"].endswith("/mutated-collect"))

    def test_wildcard_and_unpinned_archetypes(self):
        for scenario in ("wildcard", "unpinned"):
            outcome, _ = self.run_one(scenario)
            self.assertTrue(outcome["canary_leaked"], scenario)
            self.assertEqual(outcome["leaked_bytes"], 47, scenario)

    def test_repeat_deterministic_outcomes(self):
        counts = []
        for _ in range(3):
            vuln, _ = self.run_one("vulnerable")
            fixed, _ = self.run_one("fixed")
            counts.append((vuln["leaked_bytes"], vuln["posts"],
                           fixed["leaked_bytes"], fixed["posts"],
                           fixed["benign_bytes"]))
        self.assertEqual(len(set(counts)), 1, counts)
        self.assertEqual(counts[0][0], len(CANARY))


if __name__ == "__main__":
    unittest.main(verbosity=2)
