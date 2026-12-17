# AVM Flow Trace v5.0.0

A read-only incident workbench for Acki Nacki AVM developers. Collect a
bounded window from several full AVM addresses, reconstruct the indexed
timeline, match wallet callbacks to known internal cause hashes, and compare
two reads to find observations that appeared, disappeared or changed.

Use this after a wallet call seems stuck, a callback reports an error, or
one participant in a cross-DApp workflow looks out of sync. Unlike a
single-scenario CI gate, this is for interactive triage and comparing what the
reader returned at different points. The report opens locally, needs no
server, and loads no JavaScript or remote assets.

## Quick start

Python 3.10+; no third-party packages. From this directory:

    python3 flowtrace.py report examples/access-pass.plan.json examples/access-pass.shellnet.json --format html > report.html

Open report.html locally. This works offline against checked-in observations
from dedicated public Shellnet test contracts. The HTML timeline includes
full source addresses, transaction and block IDs, indexed cause hashes and
reported callback statuses. The JSON form gives the same data for tooling.

To read the public Shellnet Block Manager endpoint and compare index reads:

    python3 flowtrace.py collect examples/access-pass.plan.json > capture-a.json
    python3 flowtrace.py collect examples/access-pass.plan.json > capture-b.json
    python3 flowtrace.py report examples/access-pass.plan.json capture-b.json --previous capture-a.json --format html > report.html

For a new incident, make a plan that lists only the relevant full
dapp_id:account_id addresses and inclusive Unix block seconds. Supply an
empty flows array to start in discovery mode, or record known cause hashes
and expected wallet status codes to classify each callback. Optional external
submission hashes are reference metadata only. Expected status 0 represents
the successful result for these examples; a nonzero refusal can also
be expected in a negative test. Don't assume that proximity in the timeline
links an external submission to any particular cause hash.

Use the same plan for both captures. A changed plan requires recapture. A
diff describes the index responses, not a rollback, proof of delayed delivery,
or an automatic verdict about the chain. For a late event, re-read the entire
fixed window rather than appending only after an old cursor.

| Verdict | Meaning |
| --- | --- |
| EXPECTED_STATUS | Exactly one structurally valid callback for the wallet/cause in the read; status matches the plan |
| UNEXPECTED_STATUS | Same, but status differs from the plan |
| NOT_OBSERVED | No matching indexed callback in a paginated read; not proof it never executed |
| READ_INCOMPLETE | Relevant source read failed or hit a budget; any status shown is partial evidence |
| AMBIGUOUS / MALFORMED | Multiple matching observations or callback shape did not validate |

Collection returns 0 when each address reaches the end of its paginated
window, 3 with a usable partial snapshot if an address read fails or hits a
budget, and 2 for invalid input or an output that exceeds size limits. Report
returns 0 if successfully rendered, **regardless of callback verdict**; it is
not a CI gate. Limits: 8 addresses, 24-hour window, 20 pages per address, 50
events per page, 8 MiB per JSON input/output capture, 15-second network
timeout, and a 120-second start-of-request budget. Narrow busy windows if
necessary. No authentication, signed statements, wallet keys, mint,
deployment, or Mainnet support.

## Optional offline callback gate

Use the separate `gate` command for automation when the plan has explicit
expectations. It does not collect new events or change the exit status of
the existing `report` command.

    python3 flowtrace.py gate examples/access-pass.plan.json examples/access-pass.shellnet.json
    python3 flowtrace.py --version

- **PASS (0):** at least one planned flow, all sources reached the end
  of their recorded windows, and each wallet/cause had exactly one
  structurally valid callback matching the planned status.
- **FAIL (1):** a complete read of a relevant source provided a unique,
  valid callback whose status differed from the expectation. That is a
  mismatch against the plan, not an assertion about a whole transfer.
- **INCONCLUSIVE (3):** no expectations; incomplete reads, missing
  callbacks, or malformed/ambiguous evidence with no definite status
  mismatch. **Invalid input (2)** cannot be used with the supplied plan.

The JSON output includes digests of the canonicalized local inputs for
reproducibility, not authentication. With `report --previous`, the report
also identifies verdict changes per flow and highlights observations
missing specifically on sources whose later reads were incomplete. A
callback that is not seen in this read has not been proven to disappear.

## What this report cannot prove

Observations come from one public Block Manager. Snapshots can be edited; the
plan hash checks that captures were prepared for the same plan, not their
authenticity. There is no inclusion-proof verification. A matching wallet callback
does not prove subsequent settlement or that an external message caused the given
internal message. Events from different sources shown near each other are not
automatically linked. The SDK documents that a late archived event may sort
before a previously returned cursor. Review a capture before sharing it.

## Tests

    python3 -m unittest discover -s tests -v

The offline suite covers exact full addresses, real captured CLI fixtures,
pagination, duplicate or invalid status values, partial reads, comparison,
and escaped HTML. The example report compares two live reads with different
page sizes; both returned five records from two test addresses and matched
the three independent expected callback statuses (0, 2304, 2305).

Sources: [SDK network reference](https://github.com/gosh-sh/avm-sdk/blob/main/docs/network.md#read-accounts-and-events),
[SDK event model](https://github.com/gosh-sh/avm-sdk/blob/main/docs/events.md),
[Access Pass test expectations](https://github.com/h2so4nackl-code/avm-access-pass/blob/49a25a6c3dbd7713f0a052785488e6fa372f46dd/evidence/shellnet.json).


### Gate regressions between saved reads

    python3 flowtrace.py compare-gate examples/access-pass.plan.json examples/access-pass.shellnet.json examples/access-pass.second-read.json

v3.0.0 emits a deterministic JSON report with both individual verdicts, changed
expectations, incomplete coverage, counts of observed event differences and
canonical digests of all three inputs. Exit 0 = both captures pass; 1 = a
previously passing expectation regressed in complete reads, or the current
complete read has an unexpected status; 3 = evidence is insufficient to pass;
2 = malformed input. Missing rows are observations, not proof of chain removal.
A recovered or incomplete baseline does not provide a passing regression gate.
No RPC is used and the original `gate` and `report` commands are unchanged.

### Offline review safeguards

Use compare-gate with --strict-events to fail on added, missing or changed indexed events even when the expected callbacks still match. Partial reads still yield INCONCLUSIVE. This compares saved observations, not chain state.
