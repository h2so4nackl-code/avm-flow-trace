#!/usr/bin/env python3
"""Read-only incident timelines for Acki Nacki AVM."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from pathlib import Path
import re
import sys
from time import monotonic
import urllib.request

VERSION = "5.0.0"
URL = "https://shellnet.ackinacki.org/graphql"
CALLBACK_CLASS = "11220642207492267559"
HEX = re.compile(r"[0-9a-f]{64}")
ORDER = re.compile(r"[0-9a-f]{1,256}")
ADDRESS = re.compile(r"[0-9a-f]{64}:[0-9a-f]{64}")
LIMIT = 8 * 1024 * 1024
MAX_PAGES = 20
PAGE = 50
QUERY = """query($dapp: String, $account: String, $after: String) {
  blockchain { avm_events(src_dapp_id: $dapp, src_account: $account,
   first: %i, after: $after, time_from: %i, time_to: %i) {
    pageInfo { hasNextPage endCursor }
    edges { node { chain_order time kind event_name event_class
      block_id tx_hash src_dapp_id src_account topics fields {name type value} } }
  } }
}"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pattern(rx, s):
    return isinstance(s, str) and rx.fullmatch(s) is not None


def strict_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def reject_constant(token):
    raise ValueError(f"invalid JSON number {token}")


def decode(raw):
    require(len(raw) <= LIMIT, "JSON exceeds 8 MiB limit")
    return json.loads(raw, object_pairs_hook=strict_object, parse_constant=reject_constant)


def load(path):
    require(path.is_file(), "input must be a regular file")
    with path.open("rb") as f:
        return decode(f.read(LIMIT + 1))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def uint(v, bits):
    return type(v) is int and 0 <= v < (1 << bits)


def plan(doc):
    require(type(doc["schema"]) is int and doc["schema"] == 1
            and doc["network"] == "shellnet", "unsupported plan format/network")
    start, end = doc["from"], doc["to"]
    require(uint(start, 32) and uint(end, 32) and 0 <= end - start <= 86400,
            "invalid window (maximum 24 hours)")
    addresses = doc["addresses"]
    require(isinstance(addresses, list) and 1 <= len(addresses) <= 8
            and all(pattern(ADDRESS, a) for a in addresses)
            and len(set(addresses)) == len(addresses), "use 1–8 distinct full AVM addresses")
    flows = doc["flows"]
    require(isinstance(flows, list) and len(flows) <= 100, "use 0–100 flow definitions")
    names = set()
    keys = set()
    for f in flows:
        label, wallet, cause = f["label"], f["wallet"], f["cause"]
        require(isinstance(label, str) and 1 <= len(label) <= 100 and label.isprintable()
                and label not in names, "invalid or duplicate flow label")
        require(wallet in addresses and pattern(HEX, cause)
                and (wallet, cause) not in keys, "invalid or duplicate wallet/cause pair")
        require(uint(f["expected_status"], 64), "expected status must be u64")
        external = f.get("external")
        require(external is None or (pattern(HEX, external) and external != cause),
                "external hash, if given, must be distinct from internal cause")
        names.add(label)
        keys.add((wallet, cause))
    return start, end, addresses, flows


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(query, variables):
    req = urllib.request.Request(URL, data=canonical({"query": query, "variables": variables}),
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": f"avm-flow-trace/{VERSION}"})
    with urllib.request.build_opener(NoRedirect).open(req, timeout=15) as result:
        response = decode(result.read(LIMIT + 1))
    require(not response.get("errors"), "reader returned GraphQL errors")
    return response["data"]["blockchain"]["avm_events"]


def normalize(row, address, start, end):
    origin = row["src_dapp_id"] + ":" + row["src_account"]
    require(origin == address and pattern(ADDRESS, origin), "reader returned wrong source")
    require(uint(row["time"], 32) and start <= row["time"] <= end, "event outside window")
    require(pattern(ORDER, row["chain_order"]), "invalid event cursor")
    require(pattern(HEX, row["block_id"]) and pattern(HEX, row["tx_hash"]), "invalid block/tx hash")
    name = row["event_name"]
    require(isinstance(name, str) and 0 < len(name) <= 256, "invalid event name")
    out = {"source": origin, "name": name, "time": row["time"], "order": row["chain_order"],
           "block": row["block_id"], "tx": row["tx_hash"]}
    if name == "wallet.callback":
        topics = row["topics"]
        require(isinstance(topics, list) and len(topics) <= 8, "invalid callback topics")
        out["cause_candidates"] = [t for t in topics if pattern(HEX, t)]
        fields = row["fields"]
        require(isinstance(fields, list) and len(fields) <= 128, "invalid callback fields")
        status = [f for f in fields if f["name"] == "status_code"]
        v = status[0].get("value") if len(status) == 1 and status[0].get("type") == "u64" else None
        parsed = int(v) if isinstance(v, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", v) else None
        out["status"] = parsed if (row["kind"] == "EXTERNAL" and row["event_class"] == CALLBACK_CLASS
                                   and len(topics) == len(out["cause_candidates"]) == 1
                                   and uint(parsed, 64)) else None
    return out


def collect(doc, query=request, page_size=PAGE):
    start, end, addresses, _ = plan(doc)
    scope = []
    deadline = monotonic() + 120
    for address in addresses:
        cursor, rows, pages, state = None, [], 0, "page_limit"
        dapp, account = address.split(":")
        for _ in range(MAX_PAGES):
            if monotonic() >= deadline:
                state = "time_limit"
                break
            try:
                reply = query(QUERY % (page_size, start, end), {"dapp": dapp,
                                                                 "account": account, "after": cursor})
                edges, info = reply["edges"], reply["pageInfo"]
                require(isinstance(edges, list) and len(edges) <= page_size
                        and isinstance(info["hasNextPage"], bool), "invalid page")
                page = [normalize(e["node"], address, start, end) for e in edges]
                if page:
                    left = [cursor] + [e["order"] for e in page]
                    require(all(a is None or a < b for a, b in zip(left, left[1:])),
                            "event cursor did not advance")
                    require(info["endCursor"] == page[-1]["order"], "end cursor did not match page")
                else:
                    require(not info["hasNextPage"] and info["endCursor"] in (None, cursor),
                            "empty page inconsistently marked")
                rows.extend(page)
                pages += 1
                if not info["hasNextPage"]:
                    state = "window_read"
                    break
                cursor = info["endCursor"]
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                state = "read_error"
                break
        scope.append({"address": address, "pages": pages, "state": state, "events": rows})
    return {"schema": 1, "network": "shellnet", "plan_sha256": hashlib.sha256(canonical(doc)).hexdigest(),
            "reader": URL, "sources": scope}


def check_events(snap, doc):
    start, end, addresses, _ = plan(doc)
    require(type(snap["schema"]) is int and snap["schema"] == 1 and snap["network"] == "shellnet"
            and snap["reader"] == URL and snap["plan_sha256"] == hashlib.sha256(canonical(doc)).hexdigest(),
            "snapshot does not match the plan")
    sources = snap["sources"]
    require(isinstance(sources, list) and [s["address"] for s in sources] == addresses,
            "unexpected snapshot sources")
    result, coverage = {}, {}
    for s in sources:
        address = s["address"]
        state = s["state"]
        require(state in ("window_read", "page_limit", "read_error", "time_limit") and uint(s["pages"], 8)
                and 0 <= s["pages"] <= MAX_PAGES
                and (state != "window_read" or s["pages"] > 0)
                and (state != "page_limit" or s["pages"] == MAX_PAGES), "invalid coverage")
        rows = s["events"]
        require(isinstance(rows, list) and len(rows) <= s["pages"] * PAGE, "invalid event list")
        coverage[address] = {"state": state, "pages": s["pages"], "events": len(rows)}
        prev = ""
        for e in rows:
            require(e["source"] == address and uint(e["time"], 32) and start <= e["time"] <= end
                    and pattern(ORDER, e["order"]) and prev < e["order"]
                    and pattern(HEX, e["block"]) and pattern(HEX, e["tx"])
                    and isinstance(e["name"], str) and 1 <= len(e["name"]) <= 256,
                    "invalid snapshot event")
            prev = e["order"]
            if e["name"] == "wallet.callback":
                causes = e["cause_candidates"]
                require(isinstance(causes, list) and len(causes) <= 8 and all(pattern(HEX, c) for c in causes)
                        and (e["status"] is None or (len(causes) == 1 and uint(e["status"], 64))),
                        "invalid callback in snapshot")
            result[(address, e["order"])] = e
    return result, coverage


def flow_results(flows, events, coverage):
    cache = defaultdict(list)
    for e in events.values():
        for cause in set(e["cause_candidates"]) if e["name"] == "wallet.callback" else ():
            cache[(e["source"], cause)].append(e)
    results, matched = [], set()
    for f in flows:
        hits = cache[(f["wallet"], f["cause"])]
        matched.update((e["source"], e["order"]) for e in hits)
        state = coverage[f["wallet"]]["state"]
        callback = hits[0] if len(hits) == 1 else None
        actual = callback["status"] if callback else None
        if not hits:
            verdict = "NOT_OBSERVED" if state == "window_read" else "READ_INCOMPLETE"
        elif len(hits) > 1:
            verdict = "AMBIGUOUS"
        elif actual is None:
            verdict = "MALFORMED"
        elif state != "window_read":
            verdict = "READ_INCOMPLETE"
        else:
            verdict = "EXPECTED_STATUS" if actual == f["expected_status"] else "UNEXPECTED_STATUS"
        results.append({**f, "verdict": verdict, "observed_status": actual,
                        "callbacks": [{"order": e["order"], "tx": e["tx"], "time": e["time"]} for e in hits]})
    return results, matched


def analyze(doc, snap, previous=None):
    _, _, _, flows = plan(doc)
    events, coverage = check_events(snap, doc)
    results, matched = flow_results(flows, events, coverage)
    delta, transitions = None, None
    if previous is not None:
        before, previous_coverage = check_events(previous, doc)
        before_results, _ = flow_results(flows, before, previous_coverage)
        delta = {"added": [list(k) for k in sorted(events.keys() - before.keys())],
                 "not_seen_this_read": [list(k) for k in sorted(before.keys() - events.keys())],
                 "changed": [list(k) for k in sorted(before.keys() & events.keys()) if before[k] != events[k]]}
        transitions = {
            "incomplete_before": [a for a, record in previous_coverage.items()
                                  if record["state"] != "window_read"],
            "incomplete_after": [a for a, record in coverage.items()
                                 if record["state"] != "window_read"],
            "not_seen_on_incomplete_address": [k for k in delta["not_seen_this_read"]
                                                if coverage[k[0]]["state"] != "window_read"],
            "changed_expectations": [
                {"label": current["label"], "wallet": current["wallet"], "cause": current["cause"],
                 "before": old["verdict"], "after": current["verdict"],
                 "before_status": old["observed_status"], "after_status": current["observed_status"]}
                for old, current in zip(before_results, results)
                if (old["verdict"], old["observed_status"]) != (current["verdict"], current["observed_status"])
            ],
        }
    timeline = sorted(events.values(), key=lambda e: (e["order"], e["source"]))
    return {"schema": 1, "coverage": coverage, "from": doc["from"], "to": doc["to"],
            "flows": results, "timeline": timeline, "unmatched_callbacks": sum(
                e["name"] == "wallet.callback" and (e["source"], e["order"]) not in matched
                for e in timeline), "read_comparison": delta, "coverage_comparison": transitions}


def gate(report, plan_digest, capture_digest):
    """Gate one capture against explicit local callback expectations, not against chain state."""
    differences = [f["label"] for f in report["flows"] if f["verdict"] == "UNEXPECTED_STATUS"]
    unqualified = [f["label"] for f in report["flows"] if
                   f["verdict"] not in ("EXPECTED_STATUS", "UNEXPECTED_STATUS")]
    incomplete = {a: v["state"] for a, v in report["coverage"].items() if v["state"] != "window_read"}
    if differences:
        outcome = "FAIL"
    elif incomplete or unqualified or not report["flows"]:
        outcome = "INCONCLUSIVE"
    else:
        outcome = "PASS"
    return {"schema": "avm-flow-trace-gate/v1", "verdict": outcome,
            "scope": "saved indexed callback observations only; no authenticity, causal or finality proof",
            "plan_canonical_sha256": plan_digest, "capture_canonical_sha256": capture_digest,
            "planned_flows": len(report["flows"]), "incomplete_sources": incomplete,
            "unexpected_flows": differences, "unqualified_flows": unqualified,
            "flows": [{k: f[k] for k in ("label", "wallet", "cause", "expected_status",
                                      "verdict", "observed_status", "callbacks")}
                      for f in report["flows"]]}


def compare_gate(doc, previous, current, *, strict_events=False):
    """Report regressions in saved observations, not differences in chain state."""
    report = analyze(doc, current, previous)
    before = gate(analyze(doc, previous), None, None)
    after = gate(report, None, None)
    changes = report["coverage_comparison"]["changed_expectations"]
    regressions = [c["label"] for c in changes
                   if c["before"] == "EXPECTED_STATUS" and c["after"] != "EXPECTED_STATUS"]
    deltas = report["read_comparison"]
    incomplete = before["incomplete_sources"] or after["incomplete_sources"]
    # A missing callback or a changed record is not a trusted chain regression.
    if incomplete:
        outcome = "INCONCLUSIVE"
    elif regressions or after["verdict"] == "FAIL" or (strict_events and any(deltas.values())):
        outcome = "FAIL"
    elif before["verdict"] != "PASS" or after["verdict"] != "PASS":
        outcome = "INCONCLUSIVE"
    else:
        outcome = "PASS"
    def digest(value):
        return hashlib.sha256(canonical(value)).hexdigest()

    return {"schema": "avm-flow-trace-comparison-gate/v1", "verdict": outcome,
            "scope": "saved indexed callback observations only; no authenticity, causal or finality proof",
            "plan_canonical_sha256": digest(doc), "previous_canonical_sha256": digest(previous),
            "current_canonical_sha256": digest(current), "previous_gate": before["verdict"],
            "current_gate": after["verdict"], "regressed_expectations": regressions,
            "strict_events": strict_events,
            "changed_expectations": changes,
            "coverage_comparison": report["coverage_comparison"],
            "event_difference_counts": {key: len(rows) for key, rows in deltas.items()}}


def render(report):
    def table(headers, rows):
        def cells(tag, xs):
            return "".join(f"<{tag}>{escape(str(x))}</{tag}>" for x in xs)
        body = "".join("<tr>" + cells("td", row) + "</tr>" for row in rows)
        return "<table><thead><tr>" + cells("th", headers) + "</tr></thead><tbody>" + body + "</tbody></table>"
    html = ['<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            '<title>AVM Flow Trace</title><style>body{font:16px system-ui;margin:1.5rem auto;max-width:70rem;padding:0 1rem}'
            'table{border-collapse:collapse;width:100%;margin-bottom:1rem}td,th{border:1px solid #999;'
            'padding:.45rem;text-align:left;overflow-wrap:anywhere}summary{cursor:pointer}h1{margin-bottom:0}</style>',
            '<h1>AVM Flow Trace</h1>',
            '<p>Read-only Block Manager observations. No independent proof of inclusion, unique finality, '
            'complete delivery, or causal link from a submitted external hash.</p>',
            f'<p>UTC window: {utc(report["from"])} to {utc(report["to"])}</p><h2>Callback outcomes</h2>',
            table(("Flow", "Verdict", "Expected", "Observed", "Callback records"),
                  [(f["label"], f["verdict"], f["expected_status"],
                    "—" if f["observed_status"] is None else f["observed_status"],
                    len(f["callbacks"])) for f in report["flows"]]),
            '<h2>Coverage</h2>',
            table(("Full address", "Read state", "Pages", "Events"),
                  [(a, v["state"], v["pages"], v["events"]) for a, v in report["coverage"].items()]),
            f'<p>Unmatched callbacks: {report["unmatched_callbacks"]}</p>']
    if (delta := report["read_comparison"]) is not None:
        html.append('<h2>Compared with previous read</h2>' + table(("Added", "Not seen in this read", "Changed"),
                     [tuple(len(delta[k]) for k in ("added", "not_seen_this_read", "changed"))]))
    if delta is not None and any(delta.values()):
        html.append('<details><summary>Changed observation details</summary>' + table(
            ("Difference", "Full source", "Event cursor"),
            [(kind, addr, order) for kind, keys in delta.items() for addr, order in keys]) + '</details>')
    if (changes := report["coverage_comparison"]) is not None:
        html.append(f'<p>Incomplete addresses: {len(changes["incomplete_before"])} before, '
                    f'{len(changes["incomplete_after"])} after. '
                    f'{len(changes["not_seen_on_incomplete_address"])} missing observations occurred '
                    'on addresses with incomplete reads, not proof of disappearance.</p>')
        if changes["changed_expectations"]:
            html.append('<h3>Callback observation changes</h3>' + table(
                ("Flow", "Previous verdict", "Current verdict"),
                [(flow["label"], flow["before"], flow["after"])
                 for flow in changes["changed_expectations"]]))
    html.append('<details><summary>Event timeline</summary>' + table(
        ("Time UTC", "Full source", "Event", "Transaction", "Block", "Callback cause", "Status"),
        [(utc(e["time"]), e["source"], e["name"], e["tx"], e["block"],
          ", ".join(e.get("cause_candidates", ())),
          "—" if e.get("status") is None else e["status"]) for e in report["timeline"]])
                + '</details>')
    return "\n".join(html) + "\n"


def main(args=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=VERSION)
    modes = p.add_subparsers(dest="action", required=True)
    capture = modes.add_parser("collect", help="read the public Shellnet event index")
    capture.add_argument("plan", type=Path)
    capture.add_argument("--page-size", type=int, default=PAGE, choices=range(1, PAGE + 1), metavar="1–50")
    report = modes.add_parser("report", help="analyze previously captured evidence offline")
    report.add_argument("plan", type=Path)
    report.add_argument("snapshot", type=Path)
    report.add_argument("--previous", type=Path)
    report.add_argument("--format", choices=("json", "html"), default="json")
    qualify = modes.add_parser("gate", help="evaluate explicit callback expectations against one saved capture")
    qualify.add_argument("plan", type=Path)
    qualify.add_argument("snapshot", type=Path)
    compare = modes.add_parser("compare-gate", help="gate regressions between two saved reads of one plan")
    compare.add_argument("plan", type=Path)
    compare.add_argument("previous", type=Path)
    compare.add_argument("snapshot", type=Path)
    compare.add_argument("--strict-events", action="store_true",
                         help="fail on any indexed event difference between complete reads")
    a = p.parse_args(args)
    try:
        doc = load(a.plan)
        if a.action == "collect":
            data = collect(doc, page_size=a.page_size)
            serialized = canonical(data)
            require(len(serialized) <= LIMIT, "collected snapshot exceeds 8 MiB; narrow the window")
            print(serialized.decode("ascii"))
            return 0 if all(s["state"] == "window_read" for s in data["sources"]) else 3
        snap = load(a.snapshot)
        if a.action == "compare-gate":
            data = compare_gate(doc, load(a.previous), snap, strict_events=a.strict_events)
            print(json.dumps(data, indent=2))
            return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 3}[data["verdict"]]
        if a.action == "gate":
            data = gate(analyze(doc, snap), hashlib.sha256(canonical(doc)).hexdigest(),
                        hashlib.sha256(canonical(snap)).hexdigest())
            print(json.dumps(data, indent=2))
            return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 3}[data["verdict"]]
        data = analyze(doc, snap, load(a.previous) if a.previous else None)
        print(render(data), end="") if a.format == "html" else print(json.dumps(data, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as err:
        print(f"avm-flow-trace: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
