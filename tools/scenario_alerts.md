# Compare alerts on a synthetic scenario

Use this checkout tool to check the source lines behind alerts from two
revisions of one correlation rule. Each fixture contains one positive
chain and separate benign workloads. Counts measure that single fixture.
They cannot estimate a production false-positive rate or establish a
live detection.

## Try a local exercise

Choose a new folder. The exercise constructs example alert lists from the
answer key to test the scorer. It never executes a rule.

```sh
python -m tools.scenario_alerts --scenario SCEN-004 --vendor fortigate \
  --seed 1337 --exercise out/example
python -m tools.scenario_alerts --scenario SCEN-004 --vendor fortigate \
  --seed 1337 --parsed out/example/local.json \
  --compare out/example/baseline.json out/example/noisy.json
```

The exercise exits 0 when all six outcomes match expectations. Inspect
`*.comparison.json` to see unchanged, missed, noisy, mixed, partial and
incomplete cases. The second command exits 1 for a new benign alert.
Offline CI retains exercises for SCEN-004 and SCEN-005 under `alerts/`.

## Review your own rule

1. [Prepare the mixed fixture](scenario_check.md) for SCEN-004 or SCEN-005
   and one of `fortigate`, `paloalto` or `checkpoint`. Give only
   `telemetry.cef` to the parser. Keep its complete normalized export
   and the source line numbers. The tool reruns the scenario parser check.
2. Evaluate each rule revision on that same parsed input. Export **every**
   alert for this rule and interval, including repeated alerts and quiet
   results. Keep exports private. Never infer missing line references
   from the plan. When the evaluator cannot attribute alerts to original
   source lines, this comparison is unavailable.
3. Supply `--parsed PATH --compare BASELINE CANDIDATE` with the same
   scenario, vendor and seed. Add `--require-clean` for a strict check.

Use the example `baseline.json` as the format reference. Each file
requires a nonempty `rule` and `rule_revision`, the SHA-256 of the exact
normalized export bytes as `parsed_sha256`, inclusive Unix seconds
`observed_from` and `observed_through`, Boolean `complete` and an
`alerts` list. Query bounds must agree and cover the whole fixture.
Set complete only after verifying query completeness. Revisions must
differ. Each alert needs a unique `alert_id`, integer `fired_at` on the
synthetic event clock and a nonempty list of distinct one-based input
`lines`. All must have occurred by the alert time. Accurate labels and
attribution remain the reviewer's responsibility.

## Read the results

- A chain alert needs positive support in every stage of the same alert.
  SCEN-004 requires a staging line and an egress line from the final
  60 positive transfers. The preceding 180 form the history. SCEN-005
  requires a VPN line, the complete positive login path and a share flow.
  These are support requirements for this benchmark. They do not prove
  a unique VPN identity or that the rule applied any particular threshold.
- `false_alerts` counts alerts supported only by benign rows, once each.
  `false_by_stage` counts each affected stage, so the breakdown can overlap.
  Mixed alerts cite both streams. Partial alerts cite only positive records
  with insufficient support. Neither earns credit. Extra chain alerts are
  repeats. A miss means no alert cited the complete chain.
- Exit 0 means no new miss, added repeats, extra mixed or partial alerts,
  or increase in false alerts overall or on any stage. **Existing misses
  and noise may remain.** With `--require-clean`, the candidate also needs
  exactly one chain alert and no other alerts.
- Exit 1 reports regression or an unmet strict requirement. Exit 2 withholds
  metrics for incomplete or inconsistent evidence. Review the parser
  export first. A valid pair with an unmeasurable [slowdown](#limit-slowdowns-against-the-baseline)
  retains its metrics. Reports omit raw lines, labels and alert identifiers.
  Delivery and live detection remain unmeasured.

## Check the age of all three exports

Record when the parser produced the saved export and when each rule
revision was evaluated on it. Supply these three Unix timestamps in
that order with a positive whole-day limit. The dates are operator
observations. The tool cannot authenticate them. Synthetic event times,
query bounds and local file timestamps cannot date an evaluation.

The following example uses the exercise files above and deliberately
historical timestamps. Expect exit 2 on a current clock.

```sh
python -m tools.scenario_alerts --scenario SCEN-004 --seed 1337 \
  --parsed out/example/local.json \
  --compare out/example/baseline.json out/example/unchanged.json \
  --observed-at 1700000000 1700000600 1700001200 --max-days 30
```

Each observation stays current through its timestamp plus the allowed
number of 86,400-second days. `age.inputs` shows the first stale second
for each file. `age.expires_at` is the earliest of those deadlines.
A later rule evaluation cannot renew an old parse.

A stale `no_regression` becomes `inconclusive` with exit 2. The
`measured_verdict` and historical counts remain available. A measured
regression still exits 1. To exclude persistent misses and noise,
also set `--require-clean`.

Supply the age options together and only once, with `--parsed` and
`--compare`. Rule evaluations can occur in either order, both at or
after the parse. Invalid or future dates, conflicting files and incomplete
evidence return exit 2 without measurements. Omit the two age options
to compare saved results without a freshness decision.

## Trace benign records across revisions

Look at `benign_support` to find a false alert that moved to another
record in the same stage. Each entry identifies an original source line,
its stage technique and the alert kind. Counts for purely benign alerts
(`false_alerts`) and mixed alerts (`mixed`) are separate. Each alert
adds one to each benign line it cites. Adding up those counts can
overstate the number of alerts.

For example, SCEN-004 at seed 1337 has benign backup rows at lines 10
and 12. If the baseline cites only line 10 and the candidate cites only
line 12, the stage total stays at one. The deltas are -1 and +1. Use
the original CEF file to inspect those lines.

```sh
python -m tools.scenario_alerts --scenario SCEN-004 --seed 1337 \
  --parsed out/example/local.json --compare before.json after.json \
  --no-new-benign-hits
```

The default verdict still uses alert and stage counts. With
`--no-new-benign-hits`, any positive delta adds `new_benign_hits` to
`regressions` and returns exit 1. Reductions elsewhere cannot offset it.
This includes extra repeats citing a line or a change of alert kind.
For zero tolerance use `--require-clean`.

### Check which records were cited together

A rule can regroup benign records without changing any line counts.
On SCEN-004 with seed 1337, suppose the baseline cites lines 10 and
12 together and lines 13 and 14 together. The candidate cites 10 with
13 and 12 with 14. Both have two false alerts and use each benign line
once. The candidate introduced two new combinations.

```sh
python -m tools.scenario_alerts --scenario SCEN-004 --seed 1337 \
  --parsed out/example/local.json --compare before.json after.json \
  --no-new-benign-groups
```

- `benign_groups` shows only combinations whose counts changed. Each
  row lists the sorted `benign_lines` and `other_lines` from the same
  alert. A false alert has no other lines. For a mixed alert, changing
  the accompanying records changes the group.
- `delta` is the candidate count minus the baseline count for that
  exact combination. Repeats count separately. Alert IDs, ordering
  and firing times do not identify a group. Timing checks still apply
  independently. Alerts without benign citations stay outside this list.
- Changes are informational by default. With `--no-new-benign-groups`,
  a positive delta adds `new_benign_groups` to `regressions` and returns
  1. A reduction elsewhere cannot offset it. You can combine this with
  the per-line check and the other comparison options.

## Check alert delay

Both revisions share one start time on the synthetic event clock.
`chain_ready_at` is the first second when a complete chain could be
supported. SCEN-004 needs staging and the first current transfer after
the history. SCEN-005 needs a VPN event, the last required login leg
and a share flow. Citing a later event cannot restart the clock.

Each revision reports the earliest complete `first_chain_at` and the
elapsed `delay_seconds`, regardless of export order. Mixed, partial and
benign alerts never start or stop this timer. A miss has no delay.
`delay_delta_seconds` is candidate minus baseline, or null if either
revision missed. A positive delta means the candidate was slower.
Timing alone does not affect the default verdict.

To require a timely candidate alert, give one nonnegative
`--max-delay-seconds` with `--compare`. Both observation windows must
cover the entire deadline or the tool returns exit 2 without metrics.
A miss or delay above the inclusive limit returns exit 1, even when
the baseline has the same problem. Add `--require-clean` to also
exclude repeat alerts and noise.

```sh
dir=out/timing
python -m tools.scenario_alerts --scenario SCEN-005 --seed 1337 --exercise "$dir"
python -m tools.scenario_alerts --scenario SCEN-005 --seed 1337 \
  --parsed "$dir/local.json" --compare "$dir/baseline.json" "$dir/unchanged.json" \
  --require-clean --max-delay-seconds 812
```

The exercise places its fabricated alerts at the end of the fixture,
812 seconds after the chain became observable. A limit of 811 fails.
This measures synthetic event time only. Live processing latency requires
independent lab timestamps.

## Limit slowdowns against the baseline

Add `--max-delay-increase 4` to the comparison above or to
`tools.scenario_matrix` below. The first complete candidate alert may
arrive up to four seconds later than the baseline. A five-second
slowdown adds `max_delay_increase` to `regressions` and returns exit 1
even if the absolute deadline is met. Supply a nonnegative integer
once. Zero allows no slowdown.

The comparison keeps the signed `delay_delta_seconds`. The requested
`delay_increase_check` reports the maximum, observed increase (zero
for a faster alert) and pass decision. A miss on either side leaves
the observation and decision null. For example, recovering a baseline
miss gives no prior detection to time. Without another failure the
result is inconclusive (exit 2). A new miss still fails.

The matrix applies this limit independently to each profile and lists
`unmeasured_delay_profiles` for missing comparisons. Valid complete
exports with a missed detection retain their measurements. A failure
on any profile takes priority. A clean alert on another profile cannot
offset a slowdown. Use `--max-delay-seconds` as well to catch a delay
present in both revisions.

## Compare the same rule across profiles

For SCEN-004 or SCEN-005, evaluate the same baseline and candidate
on three verified parses of one scenario plan. Supply each profile once,
with its own parser export and both rule outputs. This example uses
the synthetic exercise to check the comparison itself in a fresh folder.

```bash
for vendor in fortigate paloalto checkpoint; do
  python -m tools.scenario_alerts --scenario SCEN-005 --seed 1337 \
    --vendor "$vendor" --exercise "out/profiles/$vendor"
done
f=out/profiles/fortigate
p=out/profiles/paloalto
c=out/profiles/checkpoint
python -m tools.scenario_matrix --scenario SCEN-005 --seed 1337 \
  --profile fortigate "$f/local.json" "$f/baseline.json" "$f/unchanged.json" \
  --profile paloalto "$p/local.json" "$p/baseline.json" "$p/unchanged.json" \
  --profile checkpoint "$c/local.json" "$c/baseline.json" "$c/unchanged.json" \
  --max-delay-seconds 812
```

The example passes with one complete alert per profile. Reducing the
limit to 811 seconds fails all three. For your own comparison, replace
all nine paths with actual saved exports. Keep rule identity, ordered
revisions, query bounds and seed fixed. Each profile can use its own
parser. Both rule exports must identify the exact parsed file bytes.

- Exit 0 requires a clean candidate on every profile, including any
  requested delay limit. Each candidate needs one complete chain and
  no other alerts. An unchanged miss or repeated alert still fails.
- Exit 1 lists `failed_profiles`. Read each profile's `regressions`
  and `delay_delta_seconds`. `clean_profiles` counts correct chain and
  alert support before applying a timing limit. Add `--trace-benign`
  to locate contributing benign records across profiles.
- Exit 2 withholds the matrix for an incomplete set, invalid parse,
  mismatched identity, incomplete observation or unsupported timing
  window. The reported vendor identifies where comparison stopped.
  Check both sides of a mismatch.

This comparison does not execute a rule. All three profiles share one
plan and cannot establish production detection rates or live device
behavior. The default comparison leaves age unchecked.

### Trace benign lines across profiles

Add `--trace-benign` to the matrix command to see which records the
three profiles cite in common. Try the following with the same exercises.
All three candidates cite line 2 from REP-046 in a benign-only alert,
so the comparison exits 1. The unchanged example has an empty trace.

```bash
python -m tools.scenario_matrix --scenario SCEN-005 --seed 1337 --trace-benign \
  --profile fortigate "$f/local.json" "$f/baseline.json" "$f/noisy.json" \
  --profile paloalto "$p/local.json" "$p/baseline.json" "$p/noisy.json" \
  --profile checkpoint "$c/local.json" "$c/baseline.json" "$c/noisy.json"
```

Read `benign_support` in order of how many profiles cite each record in
the candidate, then by source line and kind. Each row identifies the
one-based plan line, technique and alert kind. Benign-only alerts
(`false_alerts`) and alerts mixing both streams (`mixed`) stay separate.
The `baseline` and `candidate` maps give citation counts per profile.
An omitted profile has zero citations on that side. Check `increased_on`
and `decreased_on` for changes, including a record that replaced another
without changing the total.

One alert can cite several lines. Use the profile totals for alert counts.
Shared lines identify common evidence to inspect. They cannot establish a
common cause. Alert IDs and event values stay out of the trace. Invalid
input on any profile withholds the entire trace. The option leaves the
verdict unchanged, including any age or delay decision.

### Date all nine exports

Append these options to the matrix command above. Substitute the actual
Unix seconds when you observed each parse, baseline and candidate, in
that order. The example dates illustrate a review with a seven-day age
limit and at most an hour between the earliest and latest observations.

```text
--max-days 7 --max-skew-seconds 3600
--observed-at fortigate 1800000000 1800000300 1800000600
--observed-at paloalto 1800000120 1800000420 1800000720
--observed-at checkpoint 1800000240 1800000540 1800000840
```

Supply a positive day limit and one set of times per profile together.
The span limit is optional. Each timestamp must be positive and no later
than the review clock. The parse must precede or coincide with both
evaluations. Either revision can run first. Invalid or incomplete dates
withhold the matrix (exit 2). Times are operator supplied and independent
of the synthetic query window and alert delay.

Check `age.expires_first` for every profile and input tied for the
earliest deadline. `expires_at` is the first stale second, one second
after the oldest timestamp plus the allowed days of 86,400 seconds.
`stale_profiles` names all expired profiles. Inspect their `age.inputs`
for individual deadlines. `age.skew_seconds` spans all nine observations,
even if every input is current.

An expired input or a span above the limit turns a passing matrix into
`inconclusive` (exit 2). The report retains the measurements and
`measured_verdict`. Staleness takes precedence over excessive span in
`age.status`. A measured failure still exits 1.
