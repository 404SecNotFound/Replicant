# Measure synthetic false alerts on REP-001

Use a checkout with Replicant installed. Everything stays on disk. These
commands create a new benchmark and then repeat the reference scoring.

```bash
python -m tools.specificity out/cadence --seed 1337
python -m tools.specificity out/cadence --seed 1337 --score out/cadence/reference.json
```

## What the fixture measures

Six seeded groups each contain five distinct source, destination and port
tuples. Each group includes a regular callback, an eight-event positive,
a seven-event benign boundary, irregular workstation traffic and a periodic
benign service. Only workstation and scheduled service traffic runs through
the first 15 minutes. The next 30 minutes are scored. Asset roles and
expected outcomes live in `truth.json` separately from `telemetry.cef`.
Some matched cases reuse event shapes by design.

The local numeric example parses FortiGate CEF from the evaluation window,
groups by tuple, requires at least eight events and applies the REP-001
gap and byte CV limits with an empty allowlist. It records fixture alerts at
the final second of the batch. Its delay describes this synthetic batch
schedule only. It ignores warm-up for the numeric check. An owner-supplied
offline rule may use warm-up to learn familiar services.

At seed 1337 the numeric example catches all 12 positives but alerts on all
six scheduled services. The denominator is 18 benign entities times half an
hour, or nine benign entity-hours. Scaling six alerts to 1,000 hours is for
comparisons on this same fixture. It cannot estimate a real SOC's alert rate.

## Compare rule revisions

1. Give the evaluator only `telemetry.cef`. Keep `truth.json` and the example
   output out of its input. Preserve event times. Run the same fixture for
   each rule revision.
2. Export one rule revision per file in the shape of `reference.json`.
   Include the input SHA-256, actual parsed count, parser revision, rule
   identity, complete query bounds in Unix seconds and alerts keyed by
   source, destination and port. Include a unique ID and event-clock
   firing time for every alert. Supply only the benchmark interval,
   including warm-up and excluding the end time. Set `complete` only
   after checking parser coverage and query completeness independently.
3. Use `--score /private/export.json` with the original directory and seed.
   Input drift, incomplete coverage, unknown entities, duplicate IDs and
   invalid times yield exit 2. Exit 0 means the score was computed.
   Review missed positives, false alerts by role, repeated alerts on each
   tuple, and the sample size and nearest-rank p50 and p95 delays from the
   eighth callback. A distinct repeat on a benign entity adds to alert load.
   Empty samples have null percentiles. The tool trusts supplied metadata
   and has no live SIEM connection.
