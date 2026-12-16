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

## Decide what to repeat

Each entry scores the plan and local receipt independently. An ingest
pack measures both. A newer plan alone cannot clear a failed receipt.
The latest matching completion wins per check. A newer stale observation
blocks reuse of an older pass. For a timestamp tie, verified failure takes
precedence, then stale evidence, then a pass. The
[ATT&CK backlog](attack_gaps.md) follows the same rule per check.
The [refresh planner](coverage_snapshot.md#plan-a-targeted-refresh)
applies it separately to each validation tier and transport.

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
- Exit 1 (`action_required`) means at least one check needs attention.
  A directory with no matching runs lists missing checks.
- Exit 2 (`inconclusive`) includes invalid packs, unknown selections and
  incomplete pilot review. Resolve invalid evidence even if individual
  entries appear current. The helper cannot safely assign every damaged
  pack to a selection.

The [scheduled and manual offline workflow](regression.md#match-full-catalog-tcp-receipts)
uses the full receipt matrix. It saves one JSON file per profile under
`scorecards/` in the synthetic artifact. A nonzero result fails the job.
To monitor a retained collection, run the command again against the
original packs with the same Python version and the checkout under review.

## Optional independent REP-001 pilot

Only include the FortiGate pilot with REP-001 in the selection. Follow
[the private review procedure](coverage_snapshot.md#optional-private-pilot)
for the baseline, pair and independently obtained current scope.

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
