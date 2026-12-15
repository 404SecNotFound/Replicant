# Measure synthetic false alerts on REP-001

Use a checkout with Replicant installed. Everything stays on disk. These
commands create a new benchmark and then repeat the reference scoring.

```bash
python -m tools.specificity out/cadence --seed 1337
python -m tools.specificity out/cadence --seed 1337 --score out/cadence/reference.json
```

## Try the comparison without lab data

Run the exercise in a fresh directory. The helper generates one CEF file
and evaluates local numeric examples against it. Only the scorer sees
the separate answer key. No collector or SIEM is involved.

```bash
python -m tools.specificity out/exercise --seed 1337 --exercise
```

Start with `EXERCISE.md`. It links each result to a comparison JSON file.
The reference requires eight events and also flags six scheduled services.
The exercise preserves that noise so an unchanged result is easy to interpret.

| Export | What changes | Expected comparison |
| --- | --- | --- |
| `unchanged.json` | Same numeric test under a distinct fixture revision | No regression |
| `missed.json` | A nine-event minimum | Six missed eight-event positives |
| `noisy.json` | A seven-event minimum | Six new alerts on benign seven-event cases |
| `incomplete.json` | One row omitted during parsing | Inconclusive due to missing telemetry |

The exercise checks each affected tuple, its role and the before and after
alert counts. It writes `exercise.json` and prints the same summary. Exit 0
means the checker produced all expected outcomes, including the intentional
regressions. Exit 1 means an expectation failed. Exit 2 means setup or input
failed. The offline regression workflow retains these examples in its
synthetic artifact. They cannot be used as paired pilot exports.

To inspect one result separately, repeat its comparison. This one returns
exit 1 because the candidate lost positives.

```bash
python -m tools.specificity out/exercise --seed 1337 \
  --compare out/exercise/reference.json out/exercise/missed.json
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

## Check a change before sign-off

For a direct comparison use two distinct revisions of one rule with the
same parser revision, query bounds and synthetic input. Keep the exports
private. Run this from the checkout after creating the fixture above.

```bash
python -m tools.specificity out/cadence --seed 1337 \
  --compare /private/baseline.json /private/candidate.json
```

Each export must include an `events` array like the one in the current
`reference.json`. Export every row your parser actually saw, including
warm-up. Use `src` and `dst` strings and integer `dpt`, `proto`, `eventtime`
(Unix seconds) and `out_bytes` fields. Never fill gaps from the reference.
Both sets of rows must match the generated plan including duplicates.
Their order may differ. An older export without rows still works with
`--score` for a single count-based assessment.

| Exit | JSON verdict | Interpretation |
| --- | --- | --- |
| 0 | `no_regression` | No previously detected positive was lost and no benign tuple gained alerts. Existing misses and false alerts may remain. |
| 1 | `regression` | At least one previously detected positive was missed or one benign tuple gained alerts, including repeats. |
| 2 | `inconclusive` | Evidence was missing, inconsistent or incomparable. Resolve the reported reason before judging the rule. |

Inspect `changes` for the tuple, role and alert counts. If one service
goes quiet while a workstation starts alerting, both changes are visible
and the regression still counts. The two scores report timing and repeat
alerts on positives for review. Neither measure gates the verdict.
The SHA-256 values identify the exact export files. A comparison depends
on accurate labels and complete exports supplied by the evaluator.
It does not establish live detection performance.
