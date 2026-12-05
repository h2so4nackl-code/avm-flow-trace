import json
from pathlib import Path
import subprocess
import sys
import unittest

import flowtrace as ft

A = "1" * 64 + ":" + "f" * 64
B = "2" * 64 + ":" + "f" * 64
CAUSE = "3" * 64

def doc():
    return {"schema": 1, "network": "shellnet", "from": 10, "to": 20, "addresses": [A,B],
            "flows": [{"label": "wallet callback", "wallet": A, "cause": CAUSE, "expected_status": 0}]}

def row(address=A, order="11", value="0"):
    x,y = address.split(":")
    return {"chain_order": order, "src_dapp_id": x, "src_account": y, "time": 20,
            "block_id": "4"*64, "tx_hash": "5"*64, "event_name": "wallet.callback",
            "event_class": ft.CALLBACK_CLASS, "kind": "EXTERNAL", "topics": [CAUSE],
            "fields": [{"name": "status_code", "type": "u64", "value": value}]}

def page(rows, more=False):
    return {"edges": [{"node": r} for r in rows], "pageInfo":
            {"hasNextPage": more, "endCursor": rows[-1]["chain_order"] if rows else None}}

def snap(d, rows=(), broken=False):
    def get(q,v):
        address = v["dapp"] + ":" + v["account"]
        if broken and address == A:
            raise OSError("offline")
        return page([r for r in rows if r["src_dapp_id"] + ":" + r["src_account"] == address])
    return ft.collect(d,get)

class Core(unittest.TestCase):
    def test_discovery_without_expected_flows(self):
        d = doc()
        d["flows"] = []
        answer = ft.analyze(d,snap(d,[row(),row(B)]))
        self.assertEqual(len(answer["timeline"]),2)
        self.assertEqual(answer["unmatched_callbacks"],2)

    def test_wrong_address_returned_by_reader(self):
        d = doc()
        result = ft.collect(d,lambda q,v: page([row(B)]))
        self.assertEqual(result["sources"][0]["state"],"read_error")
        self.assertEqual(result["sources"][0]["events"],[])

    def test_exact_address(self):
        d = doc()
        result = ft.analyze(d,snap(d,[row(B)]))
        self.assertEqual(result["flows"][0]["verdict"],"NOT_OBSERVED")
        self.assertEqual(result["unmatched_callbacks"],1)
    def test_expected_status(self):
        d = doc()
        self.assertEqual(ft.analyze(d,snap(d,[row()]))["flows"][0]["verdict"], "EXPECTED_STATUS")
    def test_unexpected_status(self):
        d = doc()
        answer = ft.analyze(d,snap(d,[row(value="2305")]))["flows"][0]
        self.assertEqual((answer["verdict"],answer["observed_status"]),("UNEXPECTED_STATUS",2305))
    def test_large_valid_integer(self):
        d = doc()
        d["flows"][0]["expected_status"] = (1<<64)-1
        self.assertEqual(ft.analyze(d,snap(d,[row(value=str((1<<64)-1))]))["flows"][0]["verdict"],"EXPECTED_STATUS")
    def test_out_of_range_status(self):
        d = doc()
        self.assertEqual(ft.analyze(d,snap(d,[row(value=str(1<<64))]))["flows"][0]["verdict"],"MALFORMED")
    def test_ambiguous_callback(self):
        d = doc()
        self.assertEqual(ft.analyze(d,snap(d,[row(),row(order="12")]))["flows"][0]["verdict"],"AMBIGUOUS")
    def test_format_ambiguous_status_field(self):
        d,r = doc(),row()
        r["fields"] *= 2
        self.assertEqual(ft.analyze(d,snap(d,[r]))["flows"][0]["verdict"],"MALFORMED")
    def test_wrong_kind(self):
        d,r = doc(),row()
        r["kind"] = "INTERNAL"
        self.assertEqual(ft.analyze(d,snap(d,[r]))["flows"][0]["verdict"],"MALFORMED")
    def test_time_filter_rejected(self):
        d,r = doc(),row()
        r["time"] += 1
        self.assertEqual(ft.analyze(d,snap(d,[r]))["flows"][0]["verdict"],"READ_INCOMPLETE")
    def test_missing_event_network_error(self):
        d = doc()
        ans = ft.analyze(d,snap(d,broken=True))
        self.assertEqual(ans["flows"][0]["verdict"],"READ_INCOMPLETE")
        self.assertEqual(ans["coverage"][B]["state"],"window_read")
    def test_pagination(self):
        d = doc()
        def get(q,v):
            if v["dapp"] == B.split(":")[0]:
                return page([])
            return page([row()],True) if v["after"] is None else page([row(order="12")])
        answer = ft.analyze(d,ft.collect(d,get,page_size=1))
        self.assertEqual(answer["coverage"][A]["pages"],2)
        self.assertEqual(answer["flows"][0]["verdict"],"AMBIGUOUS")
    def test_cursor_loop_retains_partial_without_passing(self):
        d = doc()
        ans = ft.analyze(d,ft.collect(d,lambda q,v: page([row()],True)))
        self.assertEqual(ans["coverage"][A],{"state": "read_error","pages": 1,"events": 1})
        self.assertEqual(ans["flows"][0]["verdict"], "READ_INCOMPLETE")
        self.assertEqual(ans["flows"][0]["observed_status"], 0)
    def test_mismatched_page_cursor(self):
        d = doc()
        r = page([row()])
        r["pageInfo"]["endCursor"] = "99"
        ans = ft.analyze(d,ft.collect(d,lambda q,v: r))
        self.assertEqual(ans["coverage"][A]["events"],0)
        self.assertEqual(ans["flows"][0]["verdict"],"READ_INCOMPLETE")
    def test_page_budget(self):
        d = doc()
        def get(q,v):
            if v["dapp"] == B.split(":")[0]:
                return page([])
            n = int(v["after"],16) + 1 if v["after"] else 1
            return page([row(order=f"{n:04x}")],True)
        ans = ft.analyze(d,ft.collect(d,get))
        self.assertEqual(ans["coverage"][A]["state"],"page_limit")
        self.assertEqual(ans["coverage"][A]["events"],ft.MAX_PAGES)
    def test_time_budget(self):
        from unittest.mock import patch
        d = doc()
        with patch("flowtrace.monotonic",side_effect=[0,121,122]):
            self.assertEqual(ft.collect(d)["sources"][0]["state"],"time_limit")
    def test_compare_discrepancies(self):
        d = doc()
        first = snap(d,[row(order="10"),row(order="11")])
        second = snap(d,[row(order="11",value="3"),row(order="12")])
        self.assertEqual(ft.analyze(d,second,first)["read_comparison"],
                         {"added":[[A,"12"]],"not_seen_this_read":[[A,"10"]],"changed":[[A,"11"]]})
    def test_missing_event_not_terminal_fail(self):
        d = doc()
        a = ft.analyze(d,snap(d),snap(d,[row()]))
        self.assertEqual(a["flows"][0]["verdict"],"NOT_OBSERVED")
        self.assertEqual(a["read_comparison"]["not_seen_this_read"],[[A,"11"]])
    def test_snapshot_bound_to_plan(self):
        d = doc()
        s = snap(d)
        d["to"] += 1
        with self.assertRaisesRegex(ValueError,"does not match"):
            ft.analyze(d,s)
    def test_comparison_checks_previous_scope(self):
        d = doc()
        first = snap(d)
        d["from"] -= 1
        with self.assertRaisesRegex(ValueError,"does not match"):
            ft.analyze(d,snap(d),first)
    def test_refuses_bad_plan(self):
        d = doc()
        d["addresses"].append(A)
        with self.assertRaisesRegex(ValueError,"distinct"):
            ft.plan(d)
    def test_external_not_used_as_cause(self):
        d = doc()
        d["flows"][0]["external"] = "6"*64
        r = row()
        r["topics"] = [d["flows"][0]["external"]]
        self.assertEqual(ft.analyze(d,snap(d,[r]))["flows"][0]["verdict"],"NOT_OBSERVED")
    def test_no_unsafe_html(self):
        d = doc()
        d["flows"][0]["label"] = "<img onerror=alert(1)>"
        x = ft.render(ft.analyze(d,snap(d,[row()])))
        self.assertNotIn("<img",x)
        self.assertIn("&lt;img",x)
        self.assertIn("Content-Security-Policy",x)
    def test_duplicate_json_keys(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            ft.decode(b'{"a":1,"a":2}')
    def test_snapshot_example_cli(self):
        root = Path(__file__).resolve().parents[1]
        args = [sys.executable,str(root/"flowtrace.py"),"report",
                str(root/"examples/access-pass.plan.json"),str(root/"examples/access-pass.shellnet.json")]
        output = subprocess.run(args,capture_output=True,check=True)
        ans = json.loads(output.stdout)
        self.assertEqual([x["observed_status"] for x in ans["flows"]],[0,2304,2305])
        self.assertEqual(set(x["verdict"] for x in ans["flows"]),{"EXPECTED_STATUS"})
        self.assertEqual(len(ans["coverage"]),2)
        html = subprocess.run(args+["--format","html"],capture_output=True,check=True)
        self.assertIn(b"2305",html.stdout)
        self.assertIn(b"Event timeline",html.stdout)

if __name__ == "__main__":
    unittest.main()
