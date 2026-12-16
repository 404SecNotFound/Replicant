# Review rule compatibility across profiles

Use this checkout helper to prepare a field review for a rule author. It
checks the exact keys and action filters you name. It builds one synthetic
plan with both controls, uses the local CEF parser and writes Markdown to
standard output. Add `--json` for per-field evidence in CI. No settings,
manifests, delivery or rule executions are required.

## Compare an existing rule

```sh
python -m tools.rule_report REP-001 --seed 1337 --intensity low \
  --group-by traffic:forward/rt --group-by traffic:forward/proto \
  --optional traffic:forward/externalId
```

This example exits 0 with `adapt`. FortiGate uses `FTNTFGTeventtime`.
PAN-OS renders protocol names and uses `cn1` with the `SessionID` label.
Check Point time is in milliseconds. Its missing session ID is visible
as an optional blocker. If the rule joins sessions by ID, make that key
required with `--group-by`. The review will then exit 1.

Repeat `--vendor` to restrict the profiles. Specify each logical selector
once, using the [grouping syntax](portability.md). Every required key
must preserve its own distinctions. The tool does not test a composite
join or evaluate thresholds, time windows or detection logic.

## Investigate a blocker

```sh
python -m tools.rule_report REP-022 --group-by utm:ips/act --json
python -m tools.rule_report REP-028 --group-by event:system@Edit/FTNTFGTcfgpath
```

Both commands deliberately exit 1 at low intensity and seed 1337.

- REP-022 has 38 IPS records. PAN-OS and Check Point match the expected
  action translation on every record. PAN-OS distinguishes 28 resets
  from ten blocks. Check Point still collapses the two groups into one.
  A filter on `Prevent` cannot distinguish them.
- REP-028 has eight edits. The configuration path check covers those
  eight records. The action check covers all 14 system rows, since another
  action might match the same native filter. If the grouping audit provides
  a checked alternative, the report suggests it for review. The original
  required filter still blocks.

## Interpret the evidence

The [grouping audit](portability.md) checks for splits, collapses and
ambiguous filters. A second local render of the same deterministic plan
checks [field presence](field_review.md) and [typed values](value_review.md)
for every selected row. A consistent but incorrect translation can
preserve groups and still fail the typed check.

| Evidence | Interpretation |
| --- | --- |
| `rows`, `present`, `matched` | Selected rows, populated native values and values matching the plan after the expected conversion. Missing planned values cannot satisfy a required key. |
| `status`, `logical_groups`, `native_groups` | Grouping result and distinct counts from usable pairs. Equal counts alone cannot prove grouping. |
| `faults`, `action_faults` | Value and whole-family filter faults. `first_fault_line` is the earliest available one-based full-plan line. |
| `verdict`, `next_step` | Combined decision and a suggested review step. Optional rows have their own verdicts without affecting the profile. |

Exit 0 means `direct` or `adapt` for every required key. Exit 1 means
`blocked`. A required selector with no rows takes precedence and returns
`inconclusive` (exit 2). Invalid selections, incomplete plans and malformed
CEF also return 2 and withhold recommendations.

Keep the plan SHA-256, preset and limitations with the review. Single-value
samples cannot exercise distinctions. Parser-only entries retain that
limit. Reports omit raw CEF and observed values. Validate the independent
parser and actual rule separately. Delivery and detection stay `not_run`.
