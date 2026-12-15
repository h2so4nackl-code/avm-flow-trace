import json
from pathlib import Path
import subprocess
import sys
import unittest

import flowtrace as ft
from test_flowtrace import doc, row, snap


class CompareGate(unittest.TestCase):
    def test_scopes_and_deterministic_digest(self):
        plan = doc()
        capture = snap(plan, [row()])
        compared = ft.compare_gate(plan, capture, capture)
        self.assertEqual(compared["verdict"], "PASS")
        self.assertEqual(compared["previous_canonical_sha256"], compared["current_canonical_sha256"])
        self.assertEqual(compared["event_difference_counts"], {"added": 0, "not_seen_this_read": 0, "changed": 0})

    def test_missing_callback_vs_incomplete_read(self):
        plan = doc()
        baseline = snap(plan, [row()])
        missing = ft.compare_gate(plan, baseline, snap(plan))
        self.assertEqual(missing["verdict"], "FAIL")
        self.assertEqual(missing["regressed_expectations"], ["wallet callback"])
        incomplete = ft.compare_gate(plan, baseline, snap(plan, broken=True))
        self.assertEqual(incomplete["verdict"], "INCONCLUSIVE")
        self.assertEqual(incomplete["event_difference_counts"]["not_seen_this_read"], 1)

    def test_recovery_does_not_make_baseline_qualified(self):
        plan = doc()
        self.assertEqual(ft.compare_gate(plan, snap(plan), snap(plan, [row()]))["verdict"], "INCONCLUSIVE")

    def test_cli_with_existing_public_fixtures(self):
        root = Path(__file__).resolve().parents[1]
        args = [sys.executable, "flowtrace.py", "compare-gate", "examples/access-pass.plan.json",
                "examples/access-pass.shellnet.json", "examples/access-pass.second-read.json"]
        a = subprocess.run(args, cwd=root, capture_output=True, check=True)
        b = subprocess.run(args, cwd=root, capture_output=True, check=True)
        self.assertEqual(a.stdout, b.stdout)
        self.assertEqual(json.loads(a.stdout)["verdict"], "PASS")
