# Review a REP-001 candidate offline

Use `python -m tools.release_readiness` from a source checkout to bring
plan freshness, parser changes and rule outcomes into a single JSON
report. It rechecks the original files locally. Keep them private and
use non-sensitive revision labels because the report repeats those labels.
It does not print raw events, tuples, alert IDs or file paths.

## Run a review

Use a trusted FortiGate REP-001 plan pack with both controls, a full preset
and no parameter overrides. Keep the original `RUN-*` directory name.
Use the same seed for the plan and the benchmark. They have distinct inputs.

1. Give two revisions of one parser the pack's `telemetry.cef`. Preserve
   source line numbers in the [two normalized exports](parser_check.md#check-a-parser-revision).
2. Give two revisions of one rule the separate [synthetic REP-001 benchmark](specificity.md#compare-rule-revisions).
   Both must use the candidate parser revision. Supply the complete parsed
   rows and the same query bounds for each rule. The checker rebuilds the
   expected fixture from the seed and checks the exported digest and rows.
   If an [older fixture](specificity.md#what-the-fixture-measures) has a
   different digest, rerun both rule revisions on the same new fixture.
3. Set `OLDEST` to the earliest actual observation time across all four
   exports in Unix seconds. Alternatively, repeat `--observed-at` for
   the individual times. The oldest wins in any order. A future or
   nonpositive value invalidates the evidence even if other times look
   current. The owner attests to these times. File modification times
   and synthetic event timestamps cannot establish freshness.
4. Set the review limits before evaluating a candidate. The miss and false alert limits
   default to zero and are inclusive. The following example allows six benign alerts
   to illustrate the noise in the numeric fixture.

```sh
python -m tools.release_readiness "$pack" --seed 1337 \
  --parser "$parser_before" "$parser_after" \
  --rules "$rule_before" "$rule_after" \
  --observed-at "$OLDEST" --max-days 30 \
  --max-missed-positives 0 --max-false-alerts 6
```

## Limit false alerts by role

A total of six false alerts can hide persistent noise from scheduled
services. Add `--max-role-alerts scheduled_service 5` to the example
above to block that case, even if the baseline shows the same six alerts.
Use `below_minimum` for short sequences and `workstation` for irregular
traffic. Each limit counts all candidate alerts for the role, including
repeats. Give each role at most once with a nonnegative integer maximum.

The report records requested maxima in `role_limits`. With complete,
current rule exports, `rules.role_checks` gives each maximum, observed
count and pass decision. Equality passes. Excess alerts add `role:NAME`
to `failed`. The overall limit still defaults to zero and per-entity
regressions still block release. Missing or stale rule evidence leaves
role counts unmeasured. An invalid role policy is inconclusive (exit 2).
Omit the option to keep the original output.

## Limit candidate delay and repeats

Add either or both options to a review with current rule exports.
Choose nonnegative whole numbers. The maximum is inclusive for each
detected positive, including cases the baseline missed.

- `--max-delay-seconds 300` allows five minutes from the case's
  eligibility time to its first alert.
- `--max-positive-repeats 0` allows only the first alert per case.

`rules.positive_checks` summarizes each requested limit with the number
of detected cases evaluated, the highest observed value, the number of
cases over the limit and the pass decision. A violation adds
`delay_seconds` or `positive_repeats` to `failed`, even if both revisions
behave identically. For example, the seed 1337 unchanged fixture has two
cases above 1,368 seconds. All twelve meet a limit of 1,369 seconds.

Misses count separately. With no detected positives, the observed value
and pass decision are null. The requested checks appear in `untested`.
A known failure such as excess misses still blocks release. Otherwise
the review is inconclusive. Omitting both options preserves the original
review output. Use the [rule comparison](specificity.md#limit-delay-and-repeats-on-each-detection)
privately to inspect individual cases.

## Limit increases against the baseline

To catch a slowdown or extra alerts on an individual case, add
`--max-delay-increase 4 --max-extra-repeats 0` to the review. Use either
option or both. Supply each once with a nonnegative integer. In this
example, a first alert four seconds later than the baseline passes.
Five seconds later blocks release, even if another case improves by
ten seconds. A single additional repeat also blocks release.

`rules.relative_checks` counts every positive detected by both revisions,
including unchanged cases. For each requested limit it reports the
maximum allowed, largest increase (zero if none), cases evaluated,
cases over the limit and pass decision. Violations add `delay_increase`
or `extra_repeats` to `failed`. The separate `rules.regression` flag
still tracks new misses and noisier benign entities.

With no shared detections, the observation and pass decision are null.
The checks are untested and the review exits 2 unless a known failure
already blocks release (exit 1). Combine these limits with the
[candidate limits](#limit-candidate-delay-and-repeats) to cover
newly detected cases and delays or repeats present in both revisions.

## Date each export separately

To identify exactly which input needs refreshing, replace the shared
`--observed-at` option with both pairs of observation times. Supply
Unix seconds in the same baseline and candidate order as the files.
Use the actual times when the measurements were taken.

```sh
python -m tools.release_readiness "$pack" --seed 1337 \
  --parser "$parser_before" "$parser_after" \
  --rules "$rule_before" "$rule_after" \
  --parser-observed-at "$parser_before_time" "$parser_after_time" \
  --rules-observed-at "$rule_before_time" "$rule_after_time" \
  --max-days 30 --max-false-alerts 6
```

This selects `replicant-readiness-2`. Read `export_freshness` for each
observation, its first stale second and its age status. A missing time
or a future or nonpositive time leaves that deadline unset. A valid
timestamp alone cannot establish that the corresponding export is
complete. The checker still verifies the supplied files.

- A stale, invalid or missing time withholds its pair. The other pair
  remains eligible for review. For instance, an expired parser baseline
  cannot hide a current rule regression. A known failure blocks the
  release. An untested pair alone makes the result inconclusive.
- `observed_at` gives the oldest of the four valid timestamps, or null
  if any are missing or invalid. On a pass, `expires_first` identifies
  all ties across the plan and four individual exports.
- Use one time format. Mixing the two formats or repeating a file pair,
  pair of times, seed or limit returns exit 2. The shared format still
  accepts repeated `--observed-at` values and uses the oldest for both
  comparisons. Both formats allow multiple `--require-check` options.

## Limit the time between observations

A 30-day age limit can admit parser results taken weeks before the
rule tests. Add `--max-skew-seconds 600` to the individually dated
example to require all four observations within ten minutes of one
another. Both parser observations and both rule observations count.
The plan has a separate freshness check. Its completion time does
not describe when the exports were measured.

- Supply one nonnegative whole number of seconds. A span of exactly
  600 seconds passes this check. A zero limit requires all four times
  to match. A shared `--observed-at` cannot establish the span.
- `export_skew` gives the limit, the elapsed seconds from earliest to
  latest and the input names at both ends, including ties. Missing,
  nonpositive or future times leave `skew_seconds` and `within_limit`
  null. Closely spaced observations can still be stale.
- At 601 seconds, `untested.export_skew` explains why the observations
  cannot support a combined pass. Current pairs still show independent
  results. A measured failure blocks release (exit 1). Otherwise the
  review is inconclusive (exit 2). Neither outcome grants an expiry
  date for a passing review.

## Check evidence through a planned release

A review can pass now and expire before a scheduled change. Add
`--valid-through "$release_epoch"` to either dated command. Supply the
last Unix second for which you need current evidence. The value must be
at or after the review clock. The checker still rejects future observation
times. Repeating the option or supplying a past deadline returns exit 2
before opening evidence.

If the first stale second is 1,800,000,001, a deadline of 1,800,000,000
fits. A deadline one second later requires a refresh. The report gives
the timing decision under `release_window`.

- `refresh` lists every known input that expires too early, soonest first.
  Each entry gives the input, its first stale second and the shortfall in
  seconds. Tied deadlines stay together. Individual dates identify each
  parser and rule revision. Shared dates give one `exports` entry based
  on the oldest observation. Plan completion always has its own deadline.
- `covered` is true when the reviewed evidence lasts through the requested
  second. A shortfall makes it false. If a plan, parser comparison or
  rule comparison could not be verified, `covered` is null and
  `unverified` names the missing checks. Known shortfalls remain visible.
- Use the top-level verdict for sign-off. Coverage only checks timing.
  An outstanding refresh makes an otherwise passing review inconclusive
  (exit 2). A measured failure still blocks release (exit 1). Neither
  grants a passing review deadline. Repeat the review with current evidence
  after renewal. Omitting the option retains the current-time check.

## Read the report

| Exit | Verdict | Decision |
|---|---|---|
| 0 | `offline_pass` | The supplied candidate meets the selected offline requirements. |
| 1 | `blocked` | Investigate every entry in `failed`. Check `untested` too. |
| 2 | `inconclusive` | Resolve the gaps under `untested` before sign-off. |

- The plan must pass Coverage replay and consistency checks. The plan end
  and oldest export observation must each be within `--max-days` (default
  30), including the final second. Future times do not count. Rebuilding
  the report cannot refresh evidence. For a passing review, `expires_at`
  gives the first stale Unix second. Add one second and the age limit
  to the earlier of plan completion and the oldest export observation.
  `expires_first` names all limiting inputs on a tie. A blocked
  or inconclusive review leaves the deadline unset. Changes to the code,
  pack or observation scope still require a new review before that date.
- The report requires the negative control, observation window, cadence
  and control separation checks in addition to the core plan checks.
  Repeat `--require-check ID` to require more plan checks. A missing or
  unmeasured requirement prevents a pass. If the pack omits a check
  found in the [replayed plan](coverage_snapshot.md#verify-plan-measurements),
  `untested` flags the plan and any missing required checks. The parser
  comparison waits for a consistent pack.
- A parser fault in the candidate blocks sign-off, even if the baseline
  already failed. Under `parser`, `change_counts` counts row and field
  checks by status. `first_changes` gives the first affected source
  line and field for each observed status. A failure at a previously
  passing position sets `regression` to true. An unchanged fault is
  persistent. A corrected candidate can pass.
- Equal totals can conceal a new fault. For example, fixing `src` on
  line 1 while breaking it on line 3 leaves the same matched row count.
  This reports one recovery and one regression. If a row disappears or
  is duplicated, a fault on a field in that row becomes unassessed.
  Check [all parser changes](parser_check.md#compare-parser-revisions)
  for the full list. A false regression flag alone cannot clear a
  failing candidate.
- A new missed positive or an increase in benign alerts for **any one
  entity** blocks the candidate even within the absolute limits. Read
  `new_misses`, `noisier_entities`, the totals and `false_alerts_by_role`.
  [Set relative limits](#limit-increases-against-the-baseline) to block
  increases in delay and repeats on shared detections.
- Missing exports leave their stage untested. Independent measurements
  remain visible. The two rule exports must identify the same parser
  revision as the candidate parser export. The owner must confirm that
  revision labels refer to the same implementation and the observations
  are complete. Neither labels nor digests authenticate the files.

`delivery` and `detection` remain `not_run` for every verdict. The
[paired lab review](../docs/detection-specs/pilot-review.md) is separate.

## Rehearse with synthetic fixtures

This creates a new temporary directory. It uses the same local parser
twice with different example labels to exercise the unchanged case.
Use independent exports for a real comparison.

```sh
dir=$(mktemp -d)
oldest=$(date +%s)
replicant validate REP-001 --tier plan --intensity medium --vendor fortigate \
  --seed 1337 --evidence-dir "$dir" --json > "$dir/plan.json"
python -m tools.specificity "$dir/rules" --seed 1337 --exercise
python - "$dir" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
from replicant.validation.sources.file import parse_cef_line

root = Path(sys.argv[1])
raw = next(root.glob("RUN-*/telemetry.cef")).read_bytes()
rows = []
for line, text in enumerate(raw.decode().splitlines(), 1):
    record = parse_cef_line(text)
    fields = dict(src=record["src"], dst=record["dst"], dpt=int(record["dpt"]),
                  proto=int(record["proto"]), eventtime=int(record["FTNTFGTeventtime"]),
                  out_bytes=int(record["out"]))
    rows.append(dict(line=line, fields=fields))
for name, revision in (("before", "fixture-1"), ("after", "replicant local CEF")):
    export = dict(parser="example", parser_revision=revision, complete=True,
                  telemetry_sha256=hashlib.sha256(raw).hexdigest(), events=rows)
    (root / (name + ".json")).write_text(json.dumps(export))
PY
python -m tools.release_readiness "$dir"/RUN-*/ --observed-at "$oldest" \
  --parser "$dir/before.json" "$dir/after.json" \
  --rules "$dir/rules/reference.json" "$dir/rules/unchanged.json" \
  --max-false-alerts 6 --max-role-alerts scheduled_service 6 --max-role-alerts workstation 0
```

Expect 486 matched plan rows, 12 positives, zero misses and six false
alerts on scheduled services. Reduce the maximum to five to see a blocked
review. Substitute `missed.json` for `unchanged.json` to see six missed
positives, or `incomplete.json` for an inconclusive observation.
