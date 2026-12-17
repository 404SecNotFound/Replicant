# Review rule compatibility across profiles

Use this checkout helper to prepare a field review for a rule author. It
checks the exact keys and action filters you name. It builds one synthetic
plan per seed with both controls, uses the local CEF parser and writes Markdown to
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
must preserve its own distinctions. Optionally check the combined key
within one family and action scope. Cross-family joins, thresholds,
time windows and detection logic remain outside this review.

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

## Check several seeds together

Repeat `--seed` to review independent plans for one preset. Use
`--min-groups` to require a minimum number of distinct logical values
per required key across the plans. The default is one. Do not add
per-plan group counts together. The same source can occur on more
than one seed.

```sh
python -m tools.rule_report REP-001 --intensity low \
  --seed 1337 --seed 42 --seed 7 --group-by traffic:forward/src --min-groups 2
```

This example exercises three distinct sources across 292 rows per
profile. Each individual plan has just one source. Replace the three
seeds with `--seed 1337 --seed 442` to see an inconclusive result.
Those two plans share one source. Offline CI saves the three-seed
example in `rule-samples.json`.

### Review missing actions

A field scoped to an action must have observations on every selected
seed. At low intensity, seed 1337 exercises a deletion while seed 42
does not. This example returns exit 2.

```sh
python -m tools.rule_report REP-028 --vendor fortigate --intensity low \
  --seed 1337 --seed 42 --group-by event:system@Delete/FTNTFGTcfgpath --json
```

Read the combined `profiles` first. Each field includes `untested_seeds`
and `single_group_seeds`. A failed comparison can include `first_fault`
with the seed and original one-based line. Follow that seed to its
individual report in `samples` for typed faults and action details.
The combined comparison checks both directions of each grouping across
plans and includes actions outside the filter. It does not combine
separate seeds into one event timeline or infer session continuity.

Repeated seeds, a nonpositive minimum, an incomplete plan or a required
action absent on any seed prevent a pass. A measured mapping failure
blocks a required field even if it also lacks enough usable groups.
Otherwise too few groups leave that field inconclusive. Optional fields
have their own results and never decide the overall verdict. The
combined JSON uses `replicant-rule-samples-1`. One seed without an
explicit minimum keeps the original report format.

## Check whether controls share a group

Use `--require-separate-controls` if your rule assumes that positive
and benign events belong to distinct groups. For example, a rule might
count all records with the same destination and port. Both fields can
survive parsing perfectly while that count still includes benign records.

```sh
python -m tools.rule_report REP-003 --seed 1337 --intensity low \
  --group-by traffic:forward/dst --group-by traffic:forward/dpt \
  --require-separate-controls
```

This example returns exit 1 on all three profiles. Each of 256 groups
contains a positive record and a benign one. Lines 1 and 2 are the
first pair to inspect. To check a different grouping across two seeds,
use the following command.

```sh
python -m tools.rule_report REP-003 --seed 1337 --seed 42 \
  --group-by traffic:forward/src --group-by traffic:forward/dst \
  --require-separate-controls --json
```

The second example returns exit 0. Each seed has 256 positive groups,
256 benign groups and no overlap. Separating the populations alone
cannot establish that a group is large enough to satisfy a count rule.
[Test rolling thresholds](count_windows.md) separately.

- All required fields must share one family and action scope. Each
  selected row contributes the tuple of parsed native values. Optional
  fields never enter the tuple. The action filter and every required
  field must pass their own checks before group counts are reported.
- Read `control_groups` for one plan or `control_groups_by_seed` in a
  combined report. A shared tuple counts once even when many lines
  repeat it. `first_shared_lines` gives the earliest conflicting pair
  in that plan. Reports omit the values. Independent seeds never share
  control groups. `--min-groups` still applies per field across seeds.
- A shared group blocks this requirement. A missing population or
  incompatible scopes make the check inconclusive. Leave the flag off
  for rules designed to compare both populations in the same group.
