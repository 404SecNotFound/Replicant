# Track evidence readiness and expiration

Use an installed source checkout and a trusted directory of unpacked
`RUN-*` packs. The scorecard replays the local evidence on every run.
It never sends events or contacts a SIEM. Keep the output private because
it contains local run IDs.

```bash
python -m tools.scorecard manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport tcp --max-days 30 \
  --warn-days 7 --technique REP-001 --technique REP-011
```

Omit `--technique` for the whole catalog. The default preset is low,
seed 1337, both controls, default anchor and no overrides. The default
profile is FortiGate and the default receipt transport is TCP. Only
standard local validation requests count. Other profiles are excluded.
`outside_scope` counts runs in this profile outside the selection.

## Compare all vendor profiles

Run the same technique selection against FortiGate, Palo Alto and Check
Point in a single review. Use trusted evidence directories that will stay
unchanged during the review. Each profile replays its own packs at the
same review time. Allow extra time for a full catalog.

```bash
python -m tools.scorecard out/first/evidence --also-from out/second/evidence \
  --vendor all --technique REP-011 --technique REP-018 --transport tcp \
  --warn-days 7 --write-suite next.yaml --limit 4
```

The `replicant-scorecard-matrix-1` report gives these views.

| Field | What to read |
| --- | --- |
| `latest` | Status of each selected technique in each profile. A receipt only counts for its own vendor and selected transport. |
| `totals` | Counts across technique and vendor combinations. Two techniques across three vendors give six entries. |
| `next_expiry` | Earliest deadline across the profiles, or null with no dated measurements. |
| `profiles` | Individual scorecards with original run IDs, any history decisions and transferability limits. |
| `verdict` | Exit 0 requires every profile to be current. Any profile needing attention gives exit 1 unless a review is inconclusive. |

A historical gap can require attention even when every entry in `latest`
is current. An inconclusive profile gives exit 2 and withholds the combined
latest statuses, totals, deadline and suite. Review the individual results.
Keep the private REP-001 pilot in a separate FortiGate review.

Optional [suite export](#export-the-next-checks) applies one limit across
all vendors. Cases are ordered by missing plan, missing receipt and
expiring pair, then technique ID and profile order (FortiGate, Palo Alto,
Check Point). Each case keeps its vendor in its ID, such as
`REP-011-checkpoint`. Review the new YAML before running it. A successful
local check establishes no live device or SIEM behavior.

## Decide what to repeat

Each entry scores the plan and local receipt independently. An ingest
pack measures both. A newer plan alone cannot clear a failed receipt.
The latest matching completion wins per check. A newer stale observation
blocks reuse of an older pass. For a timestamp tie, verified failure takes
precedence, then stale evidence, then a pass. The
[ATT&CK backlog](attack_gaps.md) follows the same rule per check.
The [refresh planner](coverage_snapshot.md#plan-a-targeted-refresh)
applies it separately to each validation tier and transport.
Use the same `--max-days` and `--warn-days` there to
[see the commands for expiring requests](coverage_snapshot.md#plan-ahead-of-expiry).

| Entry status | What to inspect |
| --- | --- |
| `failed` | Read the run report for the failed plan or receipt. |
| `stale` | Check clocks, age, replay, artifacts and component drift before repeating the run. |
| `missing_plan` | Validate the chosen preset. |
| `missing_receipt` | Run local ingestion for the requested transport. |
| `expiring` | Repeat the checks marked `expiring` before their deadlines. |
| `current` | Both local checks passed. Review transferability and field requirements separately. |

Timestamps use whole Unix seconds. Each check remains current through
`ended + max_days * 86400`. Its `expires_at` is the next second.
`next_expiry` gives the earliest deadline among nonstale measurements,
including any requested pilot. Regenerating the report cannot extend
a deadline. Future completions are stale. The default age limit is
30 days. The default warning window is zero. With `--warn-days 7`, a
deadline exactly seven days away already triggers a warning.

- Exit 0 (`current`) requires both local checks for every selected entry
  and a passing pilot if requested, all outside the warning window.
  Any requested history gap limit must also pass.
- Exit 1 (`action_required`) means at least one check needs attention.
  A directory with no matching runs lists missing checks.
- Exit 2 (`inconclusive`) includes invalid packs, unknown selections and
  incomplete pilot review. Contradictory [loopback counters](coverage_snapshot.md#check-loopback-send-statistics)
  also withhold history. Resolve invalid evidence even if individual
  entries appear current. The helper cannot safely assign every damaged
  pack to a selection.

## Export the next checks

Use `--write-suite` with a new path outside the evidence packs. Select
the techniques you own, or omit `--technique` for the full catalog.

```bash
python -m tools.scorecard manifests/evidence --technique REP-011 \
  --technique REP-018 --vendor fortigate --seed 1337 --intensity low \
  --transport udp --warn-days 7 --write-suite next.yaml --limit 2
```

Read the verdict and the `suite` field. Export leaves the scorecard exit
code intact, so a successful export can accompany exit 1. With
`status: written`, review the YAML before running it separately with
`python -m tools.regression --suite next.yaml --out out/recheck`.
Export itself runs no validation. It preserves the reviewed preset.

| Status | Next local check |
| --- | --- |
| `missing_plan` | Run the plan first. Review the new evidence before requesting receipt. |
| `missing_receipt` | Check ingestion over the selected loopback transport. |
| `expiring` | Renew the passing pair with a single ingest check. |

The suite follows this order, then technique ID within each group.
`--limit` accepts 1 to 500 with `--write-suite`. By default all eligible
checks are included. `cases` counts exported checks and `remaining` counts
eligible checks beyond the limit. Update the inventory before exporting
again.

Failures and stale results need investigation. Current checks, historical
gaps and private pilot findings add no cases. An empty selection of
eligible checks returns `empty`. An inconclusive review with invalid packs,
unusable history or inconclusive pilot results returns `withheld`. Neither
writes a file. Invalid arguments or an unsafe destination return exit 2.

The [scheduled and manual offline workflow](regression.md#match-full-catalog-tcp-receipts)
uses the full receipt matrix. It saves one JSON file per profile under
`scorecards/` in the synthetic artifact. A nonzero result fails the job.
To monitor a retained collection, run the command again against the
original packs with the same Python version and the checkout under review.

## Renew the earliest deadlines first

Use `--expiring-only` when the next maintenance window has room for
a few renewals. Supply a new suite path and a positive warning window.
For example, choose the four soonest renewals across all three profiles.

```bash
python -m tools.scorecard out/receipts/evidence --vendor all --transport tcp \
  --warn-days 7 --expiring-only --limit 4 --write-suite renew.yaml
```

A renewal requires a passing plan and a passing receipt. The earlier
expiry of those two checks sets its deadline. Ties use technique ID and
then profile order (FortiGate, Palo Alto, Check Point). The limit applies
once across profiles. Each selected ingest case rechecks both dimensions.

Read `suite.renewals` for the case IDs and first stale seconds.
`suite.remaining` counts deferred renewals in the warning window.
`suite.next_deferred_expiry` gives the first of their deadlines in Unix
seconds or null if all fit. A tie may leave another case due at the same
second as the last selected case.

The scorecard still shows every selected technique and keeps its full
verdict. Missing checks, failed or stale results, and the independent
pilot stay outside this renewal suite. An inconclusive review withholds
the export. With no renewals due the tool writes no file. Omit
`--expiring-only` to keep the default export order.

## Review regressions and recoveries

Keep successive original packs. [Include other trusted directories](coverage_snapshot.md#review-several-evidence-directories)
with `--also-from`. Add `--history-days` with a value from 1 through 90.
Omit it to keep the original scorecard format. Only `--technique` and
`--also-from` can repeat. Repeating a limit or pilot path returns exit 2.

```bash
python -m tools.scorecard manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport tcp --technique REP-011 \
  --max-days 30 --warn-days 7 --history-days 30
```

### Flag a long interruption after recovery

Add `--max-gap-seconds 300` to that command to require each uninterrupted
gap in passing evidence to last at most five minutes. Supply a nonnegative
whole number with `--history-days`. A zero limit flags any elapsed gap.
The limit applies separately to each selected plan and receipt over the
retained window, including time before the first observation.

Read `history.gap_check` for the maximum allowed, longest observed gap,
pass decision and every violating technique and check. A six-minute
receipt failure followed by a passing run still returns `action_required`
(exit 1). Two separate three-minute gaps meet the five-minute limit.
`current_verdict`, `entries` and `totals` show the latest assessment.
A passing gap check cannot clear a current failure or warning.

### Flag recurring gaps

Two three-minute interruptions can each meet the five-minute limit
above while leaving six minutes without passing evidence. Set a total
time limit or a count limit to catch that pattern.

```bash
python -m tools.scorecard manifests/evidence --technique REP-011 \
  --history-days 7 --max-gap-seconds 300 \
  --max-total-gap-seconds 300 --max-gap-count 1
```

| Option | Field under `history` | What it limits |
| --- | --- | --- |
| `--max-gap-seconds` | `gap_check` | Longest uninterrupted gap |
| `--max-total-gap-seconds` | `total_gap_check` | Seconds in all gaps combined |
| `--max-gap-count` | `gap_count_check` | Number of distinct gaps with elapsed time |

Each limit is optional, inclusive and nonnegative. Supply each once
with `--history-days`. Each decision lists its largest observed value
and every violation. Limits apply separately to the plan and receipt
of each technique. A change from failed to stale during the same gap
still counts as one interruption. Time before the first observation
counts, so choose a window covered by the retained packs.

Exceeding any limit returns exit 1 even after recovery. A gap that
starts at the exact review second has no elapsed time yet, but the
latest failure still needs attention. Inconclusive history produces
no decisions. Historical violations alone generate no suite cases.

### Read the timeline

Inspect `history` for the selected techniques. It tracks the plan and receipt independently and excludes
the optional pilot.

- `opening` gives each check's status one second before `since`.
  `changes` includes every status change from `since` through `as_of`,
  both inclusive. Tied runs use the scorecard precedence above.
  Replacement evidence takes effect before a deadline in the same
  second. An unchanged status adds no event.
- `totals` counts changes by kind. The first observation is `initial`.
  A measured failure after a passing or expiring check is a
  `regression`. Other changes to failed results are `failure`.
  A return from failed or stale evidence to a passing check is a
  `recovery`. A plan run alone cannot clear a receipt failure.
- `warning` marks a pass entering the warning period. A fresh pass
  that moves it out of that period is a `renewal`. A check becoming
  stale at its deadline is an `expiry`. A new observation that
  cannot be verified against this checkout can cause a `stale` change.

Use `history.durations` to measure gaps in **passing local evidence**.
For example, if a receipt fails at 09:00 and passes again at 09:06,
the receipt accumulates 360 failed seconds. A plan-only pass at 09:02
does not shorten that gap. These intervals describe the retained evidence.
They cannot establish how long a sensor or detection was unavailable.

- Look up the catalog ID, then `plan` or `receipt`. The `seconds` fields
  for `not_run`, `pass`, `expiring`, `failed` and `stale` add up to
  `as_of - since`. A change at `as_of` takes effect immediately but has
  no elapsed time yet. All failure reasons contribute to `failed`.
- `gap_seconds` adds missing, failed and stale time. `gap_count` counts
  uninterrupted gaps with positive duration. Changing from failed to
  stale continues one gap. Both passing and expiring checks end a gap.
  `longest_gap_seconds` includes any gap still open.
- `open_gap_since` is the start of the current gap in Unix seconds,
  clipped to `since`, or null for a passing or expiring check. A check
  with no observations is missing for the whole window.

A receipt that passes, fails and recovers in one day shows both the
regression and the recovery even if the current exit code is 0.
Without a gap limit, history alone cannot fail the job. Invalid evidence, an
inconclusive pilot review or a future completion in the selection
withholds history and returns exit 2.

The tool replays retained packs against the **current checkout**.
It rechecks the results of age-expired packs before using an earlier
verdict. Version, component, plan or artifact drift still blocks that
verdict. Deleted packs leave gaps the tool cannot reconstruct. The
scheduled and manual workflow requests 30 days with seven days of
warning. A clean runner has only the new measurements. Use a retained
collection to see changes across runs.

## Optional independent REP-001 pilot

Only include the FortiGate pilot with REP-001 in the selection. Follow
[the private review procedure](coverage_snapshot.md#optional-private-pilot)
for the baseline, pair and independently obtained current scope.
Reusing the recorded file directly or through a link makes the
scorecard inconclusive (exit 2). If two valid scopes differ, the
pilot is stale with reason `scope`. The scorecard skips the private
baseline and run files and gives the pair no expiration date.

```bash
python -m tools.scorecard manifests/evidence --technique REP-001 \
  --pilot /private/pilot --current-scope /private/current.json
```

The pair has its own fixed medium preset, seed 1337 and two 15-minute
runs. It never substitutes for a local measurement. Its deadline starts
at the earlier run completion. The report separates `pilot.parsed` from
`pilot.alerted` and omits pilot IDs, owner, rule and parser labels.
Keep pilot data out of CI. Without these inputs both results remain
`not_run`. Local checks never measure a live detection. Counts are per
catalog entry and do not estimate detection coverage.
