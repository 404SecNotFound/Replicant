# Create a validation brief and an analyst report

Run from a trusted source checkout with Replicant installed. Point the
helper at a private directory of unpacked evidence packs. It reviews the
originals again using the [snapshot checks](coverage_snapshot.md). Replay
may take several minutes for a full catalog. It needs no SIEM connection.
Use `--also-from` to [include earlier evidence directories](coverage_snapshot.md#review-several-evidence-directories).

## Try a local example

This example combines a REP-011 plan with a separate synthetic REP-001
rule comparison that deliberately loses six positive cases.

```bash
dir=$(mktemp -d)
replicant validate REP-011 --tier plan --vendor fortigate --intensity low \
  --seed 1337 --evidence-dir "$dir/packs"
oldest=$(date +%s)
python -m tools.specificity "$dir/rules" --seed 1337 --exercise
python -m tools.validation_report "$dir/packs" --out "$dir/brief" \
  --rules "$dir/rules/reference.json" "$dir/rules/missed.json" \
  --observed-at "$oldest" --seed 1337
echo "$dir/brief"
```

Open the two HTML files locally or print from your browser. The executive
brief should show one current plan, no loopback measurement, six of twelve
synthetic cases missed and no measured lab outcome.

- **executive.html** summarizes priorities, local results, the optional
  benchmark and any separately reviewed lab outcome. It omits run IDs.
- **analyst.html** adds local run IDs, UTC completion times, preset, seed,
  transferability, plan and receipt results and follow-up actions. A
  complete comparison includes false alerts by role and both export hashes.

## Show candidate limits

An unchanged revision can still miss its targets. Using the exercise
above, compare two equivalent revisions and set illustrative limits.

```bash
python -m tools.validation_report "$dir/packs" --out "$dir/limits" \
  --rules "$dir/rules/reference.json" "$dir/rules/unchanged.json" \
  --observed-at "$oldest" --seed 1337 \
  --max-missed-positives 0 --max-false-alerts 5 \
  --max-delay-seconds 1368 --max-positive-repeats 0
```

Both pages show no relative regression. The candidate still raises
six false alerts and two of twelve detections exceed the delay limit.
Raising the delay limit to 1369 seconds keeps all twelve within it.

- Supply any subset of the four options with `--rules`. Limits are
  inclusive, nonnegative integers. Repeated or invalid limits and
  limits without rule exports stop generation with exit 2.
- Misses and false alerts are totals. Other rows show the highest
  observed value and how many detected positives exceeded the limit.
  Delay starts at the eighth callback. Repeats count additional alerts
  on each detected positive, including newly recovered cases.
- A complete comparison with no candidate detections still reports
  misses and noise. Delay and repeats stay unmeasured. Stale or
  incomplete comparisons withhold the entire limits table.
- These are private, point-in-time reports. The exit code describes
  file generation. Use the [release review](release_readiness.md) for
  a decision that can block an offline release.

## Compare false alerts by role

A total of six false alerts may fit the overall limit while all six
come from scheduled services. Use the same exercise
files to check that distribution on both pages.

```sh
python -m tools.validation_report "$dir/packs" --out "$dir/roles" \
  --rules "$dir/rules/reference.json" "$dir/rules/unchanged.json" \
  --observed-at "$oldest" --max-false-alerts 6 \
  --max-role-alerts scheduled_service 5 --max-role-alerts workstation 0
```

The **False alert limits by role** table shows each requested role's
baseline and candidate counts alongside the candidate limit. A role
at its limit passes. In the unchanged example, scheduled services
exceed the limit by one and workstations stay at zero. **Review
priorities** names the roles over their limits. Neither result changes
the separate comparison of misses and increases per benign entity.

- Choose `scheduled_service`, `workstation` or `below_minimum` (short
  sequences). Give each selected role once with a nonnegative integer.
  Counts include repeat alerts. A total alert limit is optional.
- The analyst page retains the counts for all benign roles. With stale,
  incomplete or undated evidence, both pages withhold the role results.
- An invalid role policy or missing `--rules` argument exits 2 before
  writing either page. Exceeded limits appear in the reports. Use the
  [release check](release_readiness.md#limit-false-alerts-by-role)
  for an automated decision.

## Schedule local renewals

**Upcoming local renewals** counts standard requests whose latest run
passed, remains current and expires within `--warn-days`. Both pages
give the earliest expiry across all such passes, including those beyond
the warning window. With `--warn-days 0` the count stays at zero and the
first deadline remains visible.

The analyst page lists due requests in deadline order, with each run ID,
technique, intensity, seed, tier and transport. The brief omits the list.
For example, if a 29-day-old TCP pass was repeated yesterday, only the
new pass sets the renewal date. A separate plan can still be due today.

Review failed, stale and nonstandard runs separately. If the
[latest request summary](#identify-recoveries-and-outstanding-failures)
is withheld, the renewal list is also withheld. **Evidence deadlines**
retains the wider inventory, including earlier runs, synthetic comparisons
and lab pairs. Its counts can exceed the number of local renewals.

## Plan the next review

Both pages list the first UTC second when evidence in each category
will be stale. The analyst table also gives the deadline of each local
run. Keep plan-only and ingest counts separate. Each ingest run includes
a plan and counts only once here. A failed check has a deadline too.
Investigate it before refreshing the measurement.

By default, the report flags evidence due within seven days of report
creation. Change that lead time with `--warn-days N`. Zero disables the
advance warning and leaves deadlines visible. Negative values are invalid.
A warning does not change a verdict or the command exit status.

The clock starts at completion for local runs, the supplied oldest
observation for a complete synthetic comparison and the earlier run
completion for a complete lab pair. Rebuilding the pages never extends
these limits. At the default maximum age, a run is still current exactly
30 days after completion and becomes stale a second later. Stale,
excluded, unmeasured and inconclusive inputs contribute no deadlines
to the current evidence table. The pages are static. Regenerate them when a deadline passes.

## Identify recoveries and outstanding failures

Read **Latest local requests** first. For each profile the pages use
the [refresh planner's request selection](coverage_snapshot.md#plan-a-targeted-refresh).
Only standard requests with the same technique, intensity, seed, tier
and transport can replace each other. A plan or a UDP pass cannot
resolve a failed TCP receipt.

```bash
python -m tools.validation_report out/first/evidence \
  --also-from out/retest/evidence --out out/review --warn-days 7
```

- The latest completion wins. Within the same second a verified failure
  takes precedence, followed by stale evidence and then a pass. A newer
  stale run prevents reuse of an older pass.
- **Passed after failure** counts requests whose latest result passed
  after an earlier verified failure still within the age limit. Each
  counts once under passing, even with multiple previous failures.
  An expired or changed pack cannot establish a recovery.
- The analyst table labels the selected run and shows its transport.
  Earlier runs include the other observations from a tied second.
  Nonstandard requests stay outside this comparison. The raw totals
  and deadline table still include them and all earlier measurements.
  A replaced run alone no longer prompts a refresh.
- Unknown request identity, suspect completion clocks or an excluded
  pack withhold the summary. Inspect the original runs. Without a
  reliable comparison, all eligible deadlines can prompt a refresh.

This view covers observed requests only. Use the
[scorecard](scorecard.md) to check for missing plans or receipts
across a selection of techniques.

## Interpret a review

Supply `--vendor` to change the default FortiGate profile. The helper scans
immediate children named like Replicant runs. Each matching run counts
once, including repeats. A later pass cannot hide an earlier current
failure. Loopback counts cover the ingest subset. A plan alone establishes
no receipt. Stale history and invalid packs earn no current credit.
Invalid packs include contradictions in [loopback send statistics](coverage_snapshot.md#check-loopback-send-statistics).
Invalid packs can be from any vendor because their identity may be
unverifiable. The default age limit is 30 days. Set `--max-days` to a
positive integer to change it. The pages are static. Regenerate them
after changes to inputs, checkout or time window.

Both options below are independent and specific to FortiGate. Omit both
for a local inventory only.

- With `--rules BASELINE CANDIDATE`, use complete [synthetic exports](specificity.md)
  for the same fixture. Set `--seed` to the benchmark seed (default 1337)
  and supply the oldest actual observation in Unix seconds with
  `--observed-at`. You can repeat this flag in any order. Every time
  must be valid and the oldest sets the deadline. Re-exporting old
  results does not refresh them. Verify dates at the source.
  If the [benchmark input changed](specificity.md#what-the-fixture-measures),
  rerun both revisions before generating new reports.
  Missing, nonpositive or future times and incomplete comparisons
  are inconclusive. Expired comparisons stay stale. Both withhold scores.
  A relative regression means a new miss or increased false alerts on
  any benign entity. An unchanged result can still include false alerts.
- With `--pilot PRIVATE_DIRECTORY --current-scope PRIVATE_FILE`, follow
  the [paired pilot review](../docs/detection-specs/pilot-review.md).
  Provide the pre-run baseline and a separately verified current scope.
  Reusing the recorded file, including via a hard link or symlink,
  exits 2 before either page is written. If two valid scopes differ,
  both pages show a stale pilot result. The reviewer leaves the pilot
  baseline, manifests and exports unopened.
  Only that pair can support a lab result for the specific observation
  window. Neither plan replay nor the synthetic benchmark establishes one.

To see which rule export needs refreshing, supply its observation time
and the other export's time in file order. For the local example both
exports came from one exercise, so they share a time.

```bash
python -m tools.validation_report "$dir/packs" --out "$dir/dated" \
  --rules "$dir/rules/reference.json" "$dir/rules/missed.json" \
  --rules-observed-at "$oldest" "$oldest" --seed 1337
```

Both pages show the age status of each export and the first stale
second for each valid time. An export can have a current date even
if its contents are incomplete. Only a complete, current comparison
gets scores and a single entry in the evidence deadlines table.
Use one date format per review. Mixing the two time options, supplying
dates without `--rules` or repeating any option except `--observed-at` or `--also-from`
returns 2 before either page is written.

Use a new private output directory outside the checkout. Keep both pages
private and review before sharing. Neither embeds original events, owner,
rule labels or source paths. The analyst view contains local identifiers
and can reveal operational details. Both pages work offline without scripts.

Exit 0 means both files were written, even when checks failed. Exit 1
means reports were written with invalid packs excluded. Exit 2 means
the inputs, configuration or output prevented generation. Discard any
partial files after a write error. Existing directories are never reused.
