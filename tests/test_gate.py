import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_flowtrace import A, B, doc, row, snap

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/"flowtrace.py"


class GateCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def cli(self, action, plan, capture, previous=None):
        p, c = self.root/"plan.json", self.root/"capture.json"
        p.write_text(json.dumps(plan))
        c.write_text(json.dumps(capture))
        args = [sys.executable,str(SCRIPT),action,str(p),str(c)]
        if previous is not None:
            b = self.root/"before.json"
            b.write_text(json.dumps(previous))
            args.extend(["--previous",str(b)])
        run = subprocess.run(args,capture_output=True,text=True,timeout=10)
        return run.returncode, json.loads(run.stdout) if run.stdout else run.stderr

    def test_recorded_public_access_pass_fixture(self):
        plan = json.loads((ROOT/"examples/access-pass.plan.json").read_text())
        capture = json.loads((ROOT/"examples/access-pass.shellnet.json").read_text())
        code, result = self.cli("gate",plan,capture)
        self.assertEqual((code,result["verdict"]), (0,"PASS"))
        self.assertEqual([x["observed_status"] for x in result["flows"]],[0,2304,2305])
        self.assertEqual(result["plan_canonical_sha256"],capture["plan_sha256"])
        self.assertEqual(self.cli("gate",plan,capture)[1],result)

    def test_no_pass_on_discovery_or_same_account_wrong_dapp(self):
        plan = doc()
        code,result = self.cli("gate",plan,snap(plan,[row(B)]))
        self.assertEqual((code,result["verdict"]),(3,"INCONCLUSIVE"))
        self.assertEqual(result["flows"][0]["verdict"],"NOT_OBSERVED")
        plan["flows"] = []
        code,result = self.cli("gate",plan,snap(plan,[row()]))
        self.assertEqual((code,result["verdict"]),(3,"INCONCLUSIVE"))

    def test_expected_vs_failure_unless_read_incomplete(self):
        plan = doc()
        capture=snap(plan,[row(value="2305")])
        code,result = self.cli("gate", plan,capture)
        self.assertEqual((code,result["verdict"]),(1,"FAIL"))
        capture["sources"][0]["state"] = "read_error"
        code,result = self.cli("gate",plan,capture)
        self.assertEqual((code,result["verdict"]),(3,"INCONCLUSIVE"))
        self.assertEqual(result["incomplete_sources"],{A:"read_error"})

    def test_partial_read_or_malformed_and_ambiguous_never_pass(self):
        plan=doc()
        for capture,verdict in ((snap(plan,[row(),row(order="12")]),"AMBIGUOUS"),
                                (snap(plan,[row(value="-1")]),"MALFORMED"),
                                (snap(plan,broken=True),"READ_INCOMPLETE")):
            n,result=self.cli("gate",plan,capture)
            self.assertEqual((n,result["verdict"]),(3,"INCONCLUSIVE"))
            self.assertEqual(result["flows"][0]["verdict"],verdict)

    def test_wrong_report_scope_and_coverage_comparison(self):
        plan=doc()
        before=snap(plan,[row()])
        current=snap(plan,broken=True)
        n,result=self.cli("report",plan,current,previous=before)
        self.assertEqual(n,0)
        diff=result["coverage_comparison"]
        self.assertEqual(diff["not_seen_on_incomplete_address"],[[A,"11"]])
        self.assertEqual(diff["changed_expectations"][0]["before"],"EXPECTED_STATUS")
        self.assertEqual(diff["changed_expectations"][0]["after"],"READ_INCOMPLETE")
        bad=copy.deepcopy(before)
        bad["sources"][0]["events"][0]["source"] = B
        n,error=self.cli("gate",plan,bad)
        self.assertEqual(n,2)
        self.assertIn("invalid snapshot event",error)
