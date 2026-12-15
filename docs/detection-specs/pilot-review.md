# Review the REP-001 pilot privately

This source-checkout tool compares two independent lab exports to the
[REP-001 specification](REP-001.md) and the two final run manifests.
The lab owner must establish the provenance of the exports, enable the
rule, check clocks and isolate rule state. A fixture pass only tests the
review procedure. No live rule result is recorded here.

## Before collecting evidence

1. Use the FortiGate default entities and the 15-minute medium preset,
   seed 1337, original plan pacing, speed 1, current anchor and synthetic
   marking. Follow [runbook section 4](../../tasks/lab-test-runbook.md).
   Use a build that records per-control counts. Legacy runs lack that evidence.
2. Create a private directory outside the checkout. Before the run, record the
   approved owner, lab, deployed rule ID and revision, parser and revision,
   and observation allowance in `scope.json`. Set the two booleans to true
   only after checking clocks and isolating state. This is an example.

```json
{
  "owner": "fixture-owner",
  "revision": {
    "lab": "fixture-lab",
    "parser": "fixture-parser",
    "parser_revision": "2",
    "rule_id": "fixture-rule",
    "rule_revision": "3"
  },
  "settle_seconds": 600,
  "clocks_checked": false,
  "state_isolated": false
}
```

3. The allowance must cover ingestion and rule scheduling after the final
   event or run end, whichever is later. Let the positive query complete
   before starting the benign run. Keep the original records and query
   receipts separately. Copy the final manifests to `positive.manifest.json`
   and `negative.manifest.json` in this directory.

## Normalize the independent exports

Create `positive.json` and `negative.json` from the SIEM. Times are integer
Unix seconds. This deliberately incomplete example cannot pass.

```json
{
  "revision": {
    "lab": "fixture-lab",
    "parser": "fixture-parser",
    "parser_revision": "2",
    "rule_id": "fixture-rule",
    "rule_revision": "3"
  },
  "run_id": "RUN-20260616T010101Z-123456",
  "query_start": 1781571661,
  "observed_through": 1781571661,
  "complete": false,
  "raw_count": 1,
  "events": [
    {"run_id":"RUN-20260616T010101Z-123456","src":"10.20.30.139",
     "dst":"203.0.113.224","dpt":8080,"proto":6,"eventtime":1781571661,"out_bytes":832}
  ],
  "alerts": []
}
```

- Use actual export metadata for the revision. Count raw records by marker
  before parsing. Include every parsed event with its marker, source,
  destination, destination port, protocol number, mapped event time and
  outbound bytes. Do not populate missing values from the plan.
- Include every matching alert. Each object requires `alert_id`, `rule_id`,
  `rule_revision`, `run_id`, `src`, `dst`, `dpt` and `fired_at`. Only link a run
  when the source records support that link. An empty array requires a
  completed search. Keep `complete` false for gaps, query errors, truncation,
  unresolved attribution or a partial export.
- Run from the checkout with the project installed.

```bash
python -m tools.rep001_pilot /private/pilot > /private/review.json
```

Exit 0 means the supplied data matches the paired expectation. Exit 1
indicates a measured failure at receipt, mapping or rule evaluation.
Exit 2 means the available evidence is inconclusive. Inspect each side
separately when one failed. The review checks the start against the anchor
within five seconds, reconstructs fields from the local generator and
compares event multiplicity. It reports the first positive alert delay from
the eighth event, the minimum sample in this spec. Unrelated or out-of-window
alerts require review. SHA-256 digests identify inputs but cannot authenticate
them. Keep the report private along with the source files.
