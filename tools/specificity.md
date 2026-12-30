# Measure synthetic false alerts on REP-001

Use a checkout with Replicant installed. Everything stays on disk. These
commands create a new benchmark and then repeat the reference scoring.

```bash
python -m tools.specificity out/cadence --seed 1337
python -m tools.specificity out/cadence --seed 1337 --score out/cadence/reference.json
```

## Prioritize alerts with earlier observations

Run the local trial in a new directory. It generates the same synthetic
FortiGate input as the benchmark and keeps the original numeric alerts.

```bash
python -m tools.cadence_trial out/cadence-trial --seed 1337
```

Open `summary.json` first. At seed 1337 the reference raises 18 alerts.
The primary queue retains all 12 positives. The other six alerts move to
a separate review queue. **Review both queues.** An ongoing positive can
have exactly the same history as a scheduled service. The fixture assigns
that history only to benign traffic. Its result cannot establish that the
six alerts are safe to suppress.

| File | Analyst use |
| --- | --- |
| `reference.json` | Inspect all alerts and parsed events before prioritization. |
| `primary.json` | Evaluate just the proposed primary queue using the benchmark comparator. |
| `review.json` | Inspect the other original alerts, earlier and current sample sizes, mean intervals, bytes and gap between windows. |
| `comparison.json` | Inspect each change and any missed positive. The candidate represents the primary queue alone. |

The trial assigns alerts before consulting `truth.json`. For the same
source, destination, port and protocol it requires eight or more events
in **each** interval, a 15-minute warm-up and a 30-minute evaluation.
Both must meet the reference variation limits. The current mean gap,
gap across the boundary and current mean outbound bytes must each be
within 25% of the corresponding earlier mean. That tolerance is an
illustrative trial setting. Missing history, a break in continuity or
changed traffic keeps an alert in the primary queue. Only events up to
the alert time count.

`prior_activity_risk` counts distinct tuples in the review queue, the
number that would be deprioritized if all were ongoing positives.
Verify their ownership and purpose independently. The trial never updates
a live rule or an allowlist.

Exit 0 requires the expected split, zero primary misses or false alerts
and exact preservation of all alerts. Exit 1 signals a failed trial.
Exit 2 indicates an input or output error. The original benchmark and
its six-alert reference limit stay in place.

### Test ongoing positives

Run this separate challenge in a fresh directory. **Expect exit 1.**
The primary queue alone misses six positives.

```bash
python -m tools.cadence_trial out/ongoing --seed 1337 --ongoing
```

The challenge adds earlier observations for the six full-length positive
cases. Each has the same timing, protocol, destination port and outbound
bytes as a scheduled service on another tuple. The evaluation rows stay
the same. Eligibility still starts at the eighth event in the evaluation
window. Labels stay out of the CEF and queue assignment.

At seed 1337 the primary queue contains six of the twelve positives.
The separate review queue contains the other six and six service alerts.
In `summary.json`, verify that `primary_misses` and `review_positive_cases`
are both six, `both_queues_misses` is zero and `all_alerts_retained` is
true. Exit 1 by itself cannot distinguish this result from a lost alert.
The combined count checks actual queue contents. It cannot establish
that an analyst completed the reviews.

Keep both queues available. Prior activity alone cannot establish service
ownership. The challenge has a different telemetry digest. Keep its files
separate from the standard benchmark and use its own `comparison.json`.
The standard scoring and panel commands expect the original fixture.

### Compare the same rule on both histories

Run a single rule revision and parser against each fixture. Keep the seed
and observation bounds fixed. Supply the standard export first and the
ongoing export second. Both must include the complete parsed event rows.
The tool regenerates each fixture locally, checks its digest and counts
each copy of a row. It uses the evaluation window for both measurements.

For a local example, create both queue trials in fresh directories. Expect
exit 1 from the ongoing trial and the final command.

```bash
python -m tools.cadence_trial out/standard --seed 1337
python -m tools.cadence_trial out/ongoing --seed 1337 --ongoing
python -m tools.history_impact out/standard/reference.json out/ongoing/reference.json --seed 1337
python -m tools.history_impact out/standard/primary.json out/ongoing/primary.json --seed 1337
```

The reference comparison passes even though each export includes six
scheduled-service alerts. The primary comparison loses six positives
despite zero benign alerts in either primary queue. Keep the separate
queues for review. This experiment measures sensitivity to input history.
It cannot establish service ownership or a live detection rate.

- Exit 0 requires all positives in both exports and no later first alert,
  extra positive repeat or increased benign count on any entity.
- Exit 1 identifies a measured failure. `lost` counts positives detected
  only on the standard input, `recovered` counts those found only on the
  ongoing input and `missed_both` counts persistent misses. All three
  represent a miss on at least one input. Match each one-based `case`
  to the corresponding entry in the ongoing fixture's `truth.json`.
  The report includes improvements with an empty `issues` list.
- Exit 2 withholds measurements on incomplete or mismatched inputs.
  Check the seed, export order, query bounds and rule and parser revisions.

### Date both history exports

A recent ongoing trial cannot renew an old standard trial. Use the actual
observation times in Unix seconds, in the same order as the files. Either
trial can run first. These operator-supplied times are independent of the
synthetic query window. The tool cannot authenticate them.

This example uses deliberately old dates. A clock more than seven days
after the first observation gives exit 2 for this passing reference pair.

```bash
python -m tools.history_impact out/standard/reference.json out/ongoing/reference.json \
  --seed 1337 --observed-at 1700000000 1700000600 --max-days 7 --max-skew-seconds 600
```

Set `--max-days` and `--observed-at` together. The day limit must be
positive. The optional skew limit accepts zero or more seconds. Equality
passes both limits. Omit all three options to leave age unchecked.

- `age.inputs` gives deadlines for each history. `age.expires_first` names
  both when tied. The first stale second is the earlier timestamp plus
  the allowed days of 86,400 seconds plus one second.
- `age.skew_seconds` is the absolute difference between observations.
  An expired input takes precedence over excessive skew in `age.status`.
- A stale or widely separated pair retains the measurements and
  `measured_verdict`. A pass becomes inconclusive (exit 2). A measured
  failure still exits 1. Invalid or future times and repeated limits
  withhold the measurements (exit 2).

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

Use the [offline release review](release_readiness.md) to check these
rule outcomes alongside plan freshness and parser exports.

## What the fixture measures

Six seeded groups each contain five distinct source, destination and port
tuples. Each group includes a regular callback, an eight-event positive,
a seven-event benign boundary, irregular workstation traffic and a periodic
benign service. Only workstation and scheduled service traffic runs through
the first 15 minutes. The next 30 minutes are scored. Asset roles and
expected outcomes live in `truth.json` separately from `telemetry.cef`.
Some matched cases reuse event shapes by design.

The last irregular callback in each group belongs to the exclusive
45-minute endpoint. The fixture excludes it even when floating-point
rounding places it one second early. At seed 1337 this yields 820 events
on Python 3.11 and 3.12. Older fixtures can have a different input digest.
Keep the old exports with their original checkout. Regenerate the fixture
and evaluate **both** rule revisions against the same new CEF before
comparing them again. Never edit the digest to reuse an old export.
This applies to synthetic rule comparisons, reports, quality gates and
trends. The standalone REP-001 generator and paired lab runs are unchanged.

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
   invalid times yield exit 2. Repeated JSON keys in the answer key or
   either export also give an inconclusive result. Preserve repeated rows
   as separate array elements. Alerts must follow the first event for
   their tuple or share its timestamp, even during warm-up. With no limits,
   exit 0 means the score was computed.
   Review missed positives, false alerts by role, repeated alerts on each
   tuple, and the sample size and nearest-rank p50 and p95 delays from the
   eighth callback. A distinct repeat on a benign entity adds to alert load.
   Empty samples have null percentiles. The tool trusts supplied metadata
   and has no live SIEM connection.

## Find gaps in parsed telemetry

Use the standard benchmark's seed and exported JSON to check coverage
before interpreting a quiet rule. This read-only command regenerates the
expected rows locally and verifies the declared telemetry digest. It
does not score alerts or require access to a collector.

```bash
python -m tools.telemetry_gaps out/exercise/reference.json --seed 1337
python -m tools.telemetry_gaps out/exercise/incomplete.json --seed 1337
```

The [exercise](#try-the-comparison-without-lab-data) produces both files.
The first contains 820 matching rows. The second deliberately omits one
evaluation row. Expect exit 2 with `incomplete_export` and 819 exact rows.

- **Exit 0, match.** All normalized rows and their multiplicities agree
  and the export reports a complete observation. Rule behavior still
  requires a separate score.
- **Exit 1, gaps.** A complete observation has missing or unexpected rows.
  Compare `expected_rows`, `observed_rows` and `reported_rows`. A duplicate
  can mask loss when totals agree. `duplicate_excess` counts copies beyond
  the expected multiplicity, or after the first unexpected copy.
- **Exit 2, inconclusive.** Check `issues`. Incomplete or short observations
  and inconsistent counts can still yield provisional differences. Missing
  row arrays, wrong seeds, digest mismatches and malformed inputs withhold
  exact counts. For malformed event fields, inspect `invalid_event_fields`.

`missing_by_window` separates missing warm-up and evaluation rows.
`affected_by_role` counts distinct expected tuples with missing rows.
`positive_below_eight_exact` counts positives with fewer than eight exact
evaluation rows. The count describes the evidence available for scoring. A changed
value can count as one missing and one unexpected row. Check
`field_differences` for count changes by field. Even identical field totals
can hide a swap between two rows. Correct the collection or parser issue,
export again and confirm a match before scoring.

### Check when the eighth callback is available

A missing early row can delay the eighth exact callback even when the
positive still has enough rows. Read `eligibility` for the counts of
positive cases that reach eight on time, reach it late or never reach it.
The clock uses the fixture's evaluation window. Warm-up rows, unexpected
copies and changed field values cannot replace missing observations.

The standard fixture is the default. For the [ongoing challenge](#test-ongoing-positives)
use its own export and pass `--ongoing`. The wrong history gives
`fixture_mismatch` (exit 2) and withholds the estimate.

```bash
python -m tools.telemetry_gaps out/ongoing/reference.json --seed 1337 --ongoing
```

The ongoing reference contains 912 matching rows and 12 on-time positives.
At this seed, losing the first evaluation row in case 1 leaves 29 exact
rows and delays eligibility by 68 seconds. Losing one row in case 2
leaves only seven. In `eligibility.affected`, `case` is the one-based
position in the fixture's full case list, including benign cases.
Each entry gives the role, exact evaluation row count and one of two outcomes.

- `delayed` gives the difference in seconds between the observed and
  expected eighth callbacks.
- `lost` gives a null delay. The count equals `positive_below_eight_exact`.

`max_delay_seconds` covers cases reaching eight and is null if none do.
These estimates are provisional on incomplete observations. They describe
synthetic event time only. They cannot establish alert latency or prove
that a rule would fire. The report omits raw values, export paths and
entity identifiers. A matching digest cannot authenticate an export.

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
| 0 | `no_regression` | No new miss, extra benign alert or configured limit breach. Existing misses and false alerts may remain. |
| 1 | `regression` | A previously detected positive was missed, a benign tuple gained alerts or a configured limit was exceeded. |
| 2 | `inconclusive` | Evidence was missing, inconsistent or incomparable. Resolve the reported reason before judging the rule. |

Inspect `changes` for the tuple, role and alert counts. If one service
goes quiet while a workstation starts alerting, both changes are visible
and the regression still counts. The SHA-256 values identify the exact
export files. A comparison depends on accurate labels and complete
exports supplied by the evaluator. It does not establish live detection
performance.

### Set absolute limits on misses and false alerts

Two revisions can miss the same cases or raise the same false alerts.
Use `--max-missed-positives` or `--max-false-alerts` to require a particular
outcome from one export or the candidate in a comparison. Both take
nonnegative integers. An observed count equal to the maximum passes.
The false-alert count includes repeats on benign entities and excludes
warm-up. It measures alerts in this fixture's evaluation window.

Try these checks with the [exercise files](#try-the-comparison-without-lab-data).
At seed 1337 the first command passes with no misses and six false alerts.
The second exits 1 because both revisions still alert on the same six
scheduled services, exceeding the example maximum of five.

```bash
python -m tools.specificity out/exercise --seed 1337 \
  --score out/exercise/reference.json --max-missed-positives 0 --max-false-alerts 6

python -m tools.specificity out/exercise --seed 1337 \
  --compare out/exercise/reference.json out/exercise/unchanged.json \
  --max-missed-positives 0 --max-false-alerts 5
```

Inspect `candidate_checks` for the observed count, maximum and pass state
of each configured limit. Choose limits for your own fixture review.

- With limits, `--score` adds the export digest and a verdict of `pass` (0)
  or `fail` (1). Both modes require complete parsed rows for these checks.
  Partial, inconsistent or count-only evidence yields `inconclusive` (2).
- A failed limit gives `--compare` its existing `regression` verdict (1)
  even if `changes` is empty. A new miss or extra false alert on one tuple
  still fails the comparison when the candidate meets the overall limits.
- Absolute counts can be assessed when neither revision detects a positive.
  Only relative delay and repeat checks require shared positive detections.

### Limit alerts by benign role

An overall count can hide a new source of noise. Use `--max-role-alerts`
once for each role that has its own limit. For example, after running the
[exercise](#try-the-comparison-without-lab-data), allow six alerts on
scheduled services and none on workstations or seven-event boundary cases.

```bash
python -m tools.specificity out/exercise --seed 1337 \
  --compare out/exercise/reference.json out/exercise/unchanged.json \
  --max-missed-positives 0 --max-false-alerts 6 \
  --max-role-alerts scheduled_service 6 --max-role-alerts workstation 0 \
  --max-role-alerts below_minimum 0
```

At seed 1337 this passes. Reducing the scheduled service ceiling to five
fails even though the overall count is within its limit. The same option
works with `--score` on one export. Each matching alert in the evaluation
window counts, including repeats. Warm-up alerts are excluded.

Read `role_checks` for the inclusive maximum, measured count and pass
decision for each requested role. The three names above come from the
synthetic answer key and are available only during scoring. Use nonnegative
integers. Duplicate, positive or unknown roles and incomplete parsed rows
leave the result inconclusive (exit 2). A breach exits 1. Existing
per-tuple and overall checks still apply. Omitting this option preserves
the original output.

### Check first-alert delay and repeat alerts

For each positive tuple detected by both revisions, the tool compares the
first alert's delay from the eighth callback and the number of additional
alerts during evaluation. Order in the export does not matter. Changed
tuples appear in `positive_changes` even when aggregate delays and total
alert counts stay flat. Positive deltas mean later alerts or more repeats.
These changes are informational by default.

To enforce limits, pass either or both options with `--compare`. For
example, this allows up to ten seconds of additional delay and no extra
repeats per retained positive. Choose limits for your own review.

```bash
python -m tools.specificity out/cadence --seed 1337 \
  --compare /private/baseline.json /private/candidate.json \
  --max-delay-increase 10 --max-extra-repeats 0
```

- Limits are nonnegative integers. An increase equal to the limit is
  allowed. A larger increase on any one tuple returns a regression even
  when another tuple improves. Unset limits stay informational.
- Read `limits` for the configured values, `compared_positives` for the
  number of shared detections and each changed tuple's `exceeded` list
  for the failing checks. An empty `changes` array alone cannot establish
  a pass. Check the top-level verdict and process exit code.
- Misses and recoveries stay in `changes`. They lack a pair of first
  alerts. With a relative limit enabled and no shared positives, the result
  is inconclusive unless another check already establishes a regression. Incomplete telemetry always takes precedence.
- Use comparable event-clock timestamps. These delays describe the
  supplied synthetic exports. They cannot establish live SIEM latency.

### Limit delay and repeats on each detection

An unchanged revision can still fire too late. With `--score` or
`--compare`, set `--max-delay-seconds` for the time from the eighth
callback to the first alert. Use `--max-positive-repeats` for additional
alerts on that tuple during evaluation. Both limits are inclusive.
Supply each limit once as a nonnegative integer.

```sh
python -m tools.specificity out/exercise --seed 1337 \
  --compare out/exercise/reference.json out/exercise/unchanged.json \
  --max-delay-seconds 1368 --max-positive-repeats 0 --max-missed-positives 0
```

The exercise places alerts in the final second of the synthetic window.
Two cases take 1,369 seconds, so this example returns 1 even though
both revisions behave identically. Raising the delay limit to 1,369
allows both. These are fixture timings only.

- `positive_checks` lists each detected positive in the scored export
  or candidate, including recoveries. Inspect `delay_seconds`, `repeats`
  and `exceeded` for each tuple. A violation yields `fail` for scoring
  or `regression` for comparison. Relative limits still apply independently.
- Misses have no alert to time. Add `--max-missed-positives 0` to require
  every positive. With no detected positives the new checks return
  `inconclusive` (2) unless another check already failed. Benign repeats
  count toward `--max-false-alerts` only.
- Both modes require complete parsed rows. A count-only export cannot
  establish timing or repeats for this check.

## Compare revisions across separate samples

A tuning change can help on one fixture and hurt on another. Compare
the same baseline and candidate on at least two disjoint sets of plans.
From the checkout, generate two independent exercises. Use the seven-event
rule as the baseline and the eight-event reference as the candidate.

```bash
python -m tools.specificity out/first --seed 1337 --exercise
python -m tools.specificity out/second --seed 1343 --exercise
python -m tools.rule_panel \
  --pair 1337 out/first/noisy.json out/first/reference.json \
  --pair 1343 out/second/noisy.json out/second/reference.json \
  --min-fewer-false-alerts 6 --max-false-alerts 6
```

Each fixture uses six consecutive plan seeds. The first spans 1337 to
1342 and the second spans 1343 to 1348. Overlapping ranges would count
some of the same behavior twice. Separate plans still share the same
generator and assumptions. This exercise gives no live detection credit.

The example removes six seven-event boundary alerts on **each** sample.
All 24 positives still alert. Each sample retains six scheduled-service
alerts. Review the per-sample results before interpreting the totals.

- Exit 0 requires every sample to pass. A candidate must catch every
  positive. A later first alert, extra positive repeat or increased
  benign count on any tuple fails even when the overall count improves.
- Exit 1 identifies a measured failure. `--min-fewer-false-alerts`
  defaults to zero and `--max-false-alerts` is optional. Each applies
  separately to each pair. Both accept nonnegative integers once.
  Inspect `failed`, `delayed_positives`, `increased_repeats`,
  `noisier_entities` and the counts by role. Use the [pair comparison](#compare-rule-revisions)
  to inspect individual entities.
- Exit 2 withholds totals for overlapping seeds, missing or incomplete
  exports, input drift or mismatched revisions. Each export must contain
  the parsed rows for that seed. Use the same rule, ordered revision
  pair, parser revision and query bounds throughout. Correct the inputs
  and rerun the full set.

The report includes seeds and export digests. It omits file paths, entity
addresses and revision names. Keep the original files for reproduction.
Choose samples and limits before evaluating a change. Reserve fresh
samples for a final check if you used earlier runs for tuning.

### Limit each role on every sample

Use the same [benign role limits](#limit-alerts-by-benign-role) across
every candidate in the panel. For the two exercises above, allow six
scheduled service alerts per sample and none on either other role.

```bash
python -m tools.rule_panel \
  --pair 1337 out/first/noisy.json out/first/reference.json \
  --pair 1343 out/second/noisy.json out/second/reference.json \
  --max-false-alerts 6 --min-fewer-false-alerts 6 \
  --max-role-alerts scheduled_service 6 --max-role-alerts workstation 0 \
  --max-role-alerts below_minimum 0
```

Both samples pass. Lowering the scheduled service limit to five fails
both (exit 1) even though each still meets the reduction and overall
limits. A breach on a single sample also fails the panel. Each repeat
in the evaluation window counts. Warm-up alerts are excluded.

Read `role_limits` for the requested policy and each sample's
`role_checks` for the maximum, observed count and pass decision.
`failed` lists breaches such as `role:scheduled_service` separately
from `regression` and `reduction`. Supply each benign role once with a
nonnegative integer. An invalid policy or incomplete export returns
exit 2 without sample scores or totals. Omit the role limits to keep
the original output.

### Check the age of every sample

A recent retest of one seed cannot renew another. Use `--max-days`
once with one `--observed-at SEED BASELINE CANDIDATE` per pair.
Both timestamps are Unix seconds when the rule outputs were observed.
Record them separately from the synthetic event times and file modification
times. They are supplied by the operator. The report cannot authenticate them.

The following example uses deliberately historical observations for the
two exercises above. Expect exit 2 on a current clock.

```bash
python -m tools.rule_panel \
  --pair 1337 out/first/noisy.json out/first/reference.json \
  --pair 1343 out/second/noisy.json out/second/reference.json \
  --observed-at 1337 1700000000 1700000600 \
  --observed-at 1343 1700001200 1700001800 --max-days 30
```

The first stale second is the observation time plus the allowed number
of 86,400-second days plus one second. The panel's `age.expires_at` is
the earliest of those deadlines. Check each sample's `age.baseline`
and `age.candidate` to locate the export that needs renewal.

An expired pass becomes inconclusive. The report retains historical
totals and `measured_verdict` at the sample and panel levels. A measured
failure still exits 1 even when stale. Missing, repeated, unknown or
invalid observation pairs, future times and nonpositive age limits
produce exit 2 without totals. Omit both flags for a comparison with
no freshness decision.

### Limit the time across all samples

Add `--max-skew-seconds 1800` to the dated command above to require
all observations within half an hour. The example spans exactly 1,800
seconds, so it meets that limit. The historical dates still expire.
Each pair spans only 600 seconds. A 900-second limit would therefore
allow each pair on its own but withhold a combined pass even if all
observations were fresh.

`export_skew` lists every earliest and latest seed and side, the span
in seconds and whether it fits. Each sample reports its own `skew_seconds`.
An overlong pair loses its pass. A gap between otherwise qualifying
pairs affects only the panel. Check `age.status` for `skew_exceeded` or,
if any observation has expired, `stale`. A measured failure still exits 1.
An inconclusive comparison exits 2.

Use the option once with a nonnegative integer, `--max-days` and all
observation pairs. Zero requires identical timestamps. Invalid policies
withhold all totals before any export is opened. Omit the option to
keep the original age check.

## Track changes across revisions

Use `tools.quality_trends` with two or more complete [rule exports](#compare-rule-revisions).
Each `--point` takes the actual observation time in Unix seconds and one
file. Supply points oldest first. Use positive, strictly increasing
timestamps through the current second and distinct revisions of one
rule. Keep the parser revision, seed, fixture and query bounds fixed.
Start another series when any of these change.

Try this rehearsal with the numeric exercise above. The times here
are illustrative labels for synthetic observations.

```sh
python -m tools.quality_trends --seed 1337 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700086400 out/exercise/missed.json \
  --point 1700172800 out/exercise/noisy.json \
  --point 1700259200 out/exercise/unchanged.json
```

Read `points` in order. Each point reports recall as a fraction, misses,
benign alerts by role, repeats and first-alert delays from the eighth
callback. Delay percentiles use only detected positives. A null delay
means none was detected. A lower delay alongside more misses may reflect
the changed denominator.

- `vs_previous` shows the effect of the last change. `vs_first` exposes
  losses that persist through an otherwise unchanged revision. Both use
  per-entity comparisons. Recovering one case cannot offset losing another.
- Exit 1 flags new misses or increased alerts on any benign entity in
  **either** comparison for the final point. Slower first alerts and
  extra repeats on retained positives are informational unless you
  [limit increases](#limit-increases-against-both-baselines).
  [Per-detection limits](#check-delay-and-repeats-across-revisions)
  enforce absolute targets.
- Without limits, exit 0 means neither final comparison regressed. In the example, the
  second revision misses six positives. The third recovers them and
  alerts on six additional benign entities. The final revision returns
  to the original six benign alerts. Add [absolute limits](#check-limits-across-revisions)
  when those six alerts would be unacceptable.
- Exit 2 withholds the series for inconsistent, incomplete or unreadable
  evidence. Check the indicated point and its comparison partners. The
  tool never skips a gap to connect the surrounding points.

The report omits event and alert rows. Keep labels non-sensitive and
reports private. Without an age limit, the report compares historical
observations regardless of age.

## Check limits across revisions

A rule can miss the same positives on every run or repeatedly alert on
benign activity. Add either or both limits to check for these problems.
Use each limit once with a nonnegative integer. Equality passes.
Repeat `--point` for observations and `--max-role-alerts` for distinct
benign roles. Repeating a role, `--seed` or another policy option
withholds the series and returns exit 2.

```sh
python -m tools.quality_trends --seed 1337 \
  --max-missed-positives 0 --max-false-alerts 5 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700259200 out/exercise/unchanged.json
```

Both revisions have six false alerts. Expect exit 1 and
`limits_exceeded`. Raise the false alert limit to six and this example
passes. Choose limits for your own benchmark.

With these count limits alone, `replicant-trends-3` reports the following results.

- Each point's `checks` compare observed totals with each maximum.
  A pass resets that measure's `consecutive_failures` to zero and
  `failing_since` to null. A failure records the time of the first
  observation in the current sequence of failures. There is no
  measurement between observations.
- `limits_verdict` describes the latest point only. Older failures
  remain visible after recovery. `trend_verdict` keeps the independent
  comparison with the previous and first revisions.
- A relative regression still returns `regression` and exit 1 even
  within limits. Otherwise a failed final check returns
  `limits_exceeded` and exit 1. With both checks satisfied the result
  is `no_regression` and exit 0 unless an age or gap check intervenes.
- A stale final observation under `--max-days` takes precedence and
  returns exit 2. Both historical verdicts remain visible. A missing
  or invalid export still withholds the whole report.

## Track false alerts by role across revisions

A stable total can hide persistent alerts on one role. Use the same
[role limits](#limit-alerts-by-benign-role) on every revision, including
the first. The following example uses three files from the exercise.

```sh
python -m tools.quality_trends --seed 1337 \
  --max-role-alerts scheduled_service 5 --max-role-alerts below_minimum 0 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700086400 out/exercise/noisy.json \
  --point 1700172800 out/exercise/unchanged.json
```

The last revision removes all six boundary alerts. It still has six
scheduled service alerts. Expect exit 1 with `limits_exceeded`, even
though `trend_verdict` is `no_regression`. Raising the service maximum
to six lets the final point pass and retains the earlier boundary failure.

- `role_limits` records the inclusive maxima. In each point's `checks`,
  read `role:scheduled_service` and `role:below_minimum`. Each role
  tracks its own `consecutive_failures` and `failing_since`. The service
  count reaches three in this example. The boundary count resets to zero.
- Supply each selected benign role once with a nonnegative integer.
  Invalid roles or incomplete exports withhold the history (exit 2).
  The latest role checks contribute to `limits_verdict` alongside the
  other absolute limits. Expiry still withholds the current verdict.
- Any role limit selects `replicant-trends-7`, including when combined
  with the policies below. Omitting the option keeps the previous schema.

## Check delay and repeats across revisions

A rule can meet the miss budget while routinely alerting too late.
Use either limit on its own or combine them with the count, age and
gap limits. The example uses the synthetic exercise and illustrative
observation times.

```sh
python -m tools.quality_trends --seed 1337 \
  --max-delay-seconds 1368 --max-positive-repeats 0 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700086400 out/exercise/unchanged.json
```

Two of twelve detected cases exceed 1,368 seconds in both revisions.
The latest `delay_seconds` check reports two consecutive failures.
The relative comparison stays `no_regression`. Raising the deadline
to 1,369 seconds passes both points.

- With no relative or role limits these options select `replicant-trends-5`.
  At every point, including
  the first, `checks` gives the highest `observed` value, the `maximum`,
  the number of detected cases `evaluated` and the number that `exceeded`
  each requested limit. Recovered cases count. Delay starts at the
  eighth callback. Repeats are additional alerts per detected positive.
  Neither check includes benign alerts.
- A point with no detected positives has null `observed` and `passed`
  for these checks. This breaks a failure streak. Use a separate
  `--max-missed-positives` limit to enforce recall.
- A known failure still yields exit 1, including a relative regression,
  a count violation or an excessive gap. Otherwise a missing final
  measurement yields `inconclusive` and exit 2 with the history intact.
  Expired final evidence still takes precedence over all other outcomes.

## Limit increases against both baselines

A sequence of small delays can add up. To flag a first alert that gets
more than five seconds slower or any increase in repeat alerts, use
either or both options below. Use the actual observation times for
your exports. These example times and limits are illustrative.

```sh
python -m tools.quality_trends --seed 1337 \
  --max-delay-increase 5 --max-extra-repeats 0 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700086400 out/exercise/unchanged.json
```

The two example revisions give identical alerts. For a case that slows
by five seconds in each of two successive revisions, the last change
meets this limit. The ten-second increase since the first observation
still flags a regression. An improvement on another case cannot offset it.

- Without role limits these options select `replicant-trends-6` and record the inclusive
  nonnegative thresholds in `relative_limits`. Each `vs_previous` and
  `vs_first` comparison reports `relative_checks` for the requested
  measures. `evaluated` counts positives detected by both revisions,
  including unchanged cases. `observed` is the largest increase, zero
  if none increased. `exceeded` counts cases over the limit.
- If there are no shared detections, `observed` and `passed` are null.
  New misses and increased benign alerts still count as regressions.
  Recovered detections can be scored against absolute targets.
- The latest two comparisons decide `trend_verdict`. Either regression
  wins, followed by an inconclusive comparison. Older results stay
  visible after recovery. Absolute checks keep their own `limits_verdict`.
- A final regression, failed absolute check or excessive gap returns
  exit 1. Otherwise an unmeasured final comparison returns exit 2.
  An expired latest observation always returns exit 2. Omit the new
  options to keep the previous schema and behavior.

## Check the age of the latest observation

Supply `--max-days` to require a recent final observation. Add
`--warn-days` for advance notice. This example uses the exercise files
above with deliberately old timestamps. It should exit 2.

```sh
python -m tools.quality_trends --seed 1337 --max-days 30 --warn-days 7 \
  --point 1700000000 out/exercise/reference.json \
  --point 1700259200 out/exercise/unchanged.json
```

Age uses the reviewer-supplied observation time. The synthetic event
clock, query bounds and file modification times do not establish when
a rule was tested. Record the actual observation time for each export.
A new review of the same files does not renew them.

- The age limit must be a positive number of whole days. Each day is
  86,400 seconds. An observation exactly at the limit is still current.
  `expires_at` is the first stale Unix second.
- The optional warning period is a nonnegative number of whole days.
  A current observation whose deadline falls within that period,
  including the boundary, is `expiring`. This warning preserves the
  comparison exit code.
- With age options alone, `replicant-trends-2` records the check time, policy, expiry and
  `freshness` for the latest observation. Each point has its own status
  and deadline. Only the latest point controls the age check.
- When the latest point is stale, the verdict is `inconclusive` (exit 2).
  Read `trend_verdict` for the historical comparison, including any
  regression. Older points still contribute to both comparisons.
  An invalid export anywhere still withholds the series.

The tool cannot authenticate observation times or verify live SIEM
execution. These results describe synthetic rule tests only.

## Find gaps between observations

With `--max-days`, inspect `freshness_gaps` even when the latest test is
current. The report starts at the first supplied observation. It lists
intervals without an unexpired result, their combined `total_seconds`
and the longest interval in `longest_seconds`. These gaps describe the
dates of the supplied tests. They do not measure detection downtime.

- `after_point` counts observations from 1. `started_at` is that point's
  first stale second. `ended_at` is the next observation, or null if
  still open. Elapsed `seconds` exclude the end of the interval and
  stop at `checked_at` for an open gap.
- A replacement at the deadline leaves no gap. Reviewing an expired
  final result exactly at its deadline shows an open gap of zero seconds.
  The stale result still returns exit 2.
- Add `--max-gap-seconds N` once with `--max-days` to set the maximum
  length of any single gap. Zero requires continuous freshness. Equality
  passes. Without any gap limits, past gaps are informational.

Try a five-second gap with the generated exercise files. The dates in
this rehearsal simulate two observations. Use actual observation times
when reviewing real exports.

```sh
now=$(date +%s)
python -m tools.quality_trends --seed 1337 --max-days 1 --max-gap-seconds 4 \
  --point "$((now - 86406))" out/exercise/reference.json \
  --point "$now" out/exercise/unchanged.json
```

The new observation is current. The earlier result expired five seconds
before it, so the gap check fails. A limit of five seconds passes.
A gap limit selects at least `replicant-trends-4` and adds `gap_check` with the maximum,
observed length and pass state. A failure returns `gap_exceeded` (exit 1)
when the review otherwise passes. A regression, exceeded alert limit or
stale final observation keeps its verdict and the separate gap check.
Invalid evidence withholds the entire history.

## Limit recurring gaps

Two short gaps can meet the longest-gap limit while leaving evidence
expired for too long overall. To check the combined time or frequency,
add either or both of these options once with `--max-days`.

| Option | Report field | Measured value |
| --- | --- | --- |
| `--max-total-gap-seconds` | `total_gap_check` | Sum of all elapsed gap seconds |
| `--max-gap-count` | `gap_count_check` | Number of intervals with positive elapsed time |

For example, use three synthetic revisions from the exercise above.
The simulated dates leave gaps of three and five seconds.

```sh
now=$(date +%s)
python -m tools.quality_trends --seed 1337 --max-days 1 \
  --point "$((now - 172810))" out/exercise/reference.json \
  --point "$((now - 86406))" out/exercise/noisy.json \
  --point "$now" out/exercise/unchanged.json \
  --max-gap-seconds 5 --max-total-gap-seconds 7 --max-gap-count 1
```

The longest gap passes, but eight seconds and two gaps exceed both
other limits. Expect `gap_exceeded` (exit 1). Raising the limits to eight
seconds and two gaps passes. Each limit is an inclusive nonnegative
integer. Only requested checks appear. The longest-gap check above
applies only with `--max-gap-seconds`.

An open interval contributes elapsed time through the review clock.
At its start it adds zero seconds and does not count as an interruption
yet. The latest observation is already stale and the verdict remains
inconclusive. A measured regression or failed alert limit still takes
precedence over gap limits on a current review.
