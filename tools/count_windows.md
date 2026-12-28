# Test a count threshold on synthetic CEF

From an installed checkout, compare a count condition with the paired
positive and benign groups in one complete plan. This helper renders and
parses rows locally. It opens no sockets and runs no external rule.

```sh
python -m tools.count_windows REP-002 --intensity low --seed 1337
python -m tools.count_windows REP-003 --window-seconds 60 --threshold 52
python -m tools.count_windows REP-010 --vendor checkpoint --threshold 6
```

Repeat `--vendor` to select profiles. The default checks all three.
The following results use seed 1337 at low intensity and a 60-second
window. Each profile gave the same counts.

| Fixture | Group by | Count | Positive peak | Highest benign peak | Default threshold |
| --- | --- | --- | ---: | ---: | ---: |
| REP-002 | Source and destination | Distinct destination ports | 100 | 9 | 11 |
| REP-003 | Source and destination port | Distinct destinations | 52 | 9 | 11 |
| REP-010 | Source | Denied records | 50 | 4 | 6 |

## Read a threshold test

A group matches at or above the chosen count. A window ending at second
`t` contains records strictly after `t - window_seconds` through `t`.
At the same timestamp the original one-based source line breaks ties.
Repeated values stay in a distinct count until their last occurrence
leaves the window. REP-002 and REP-003 include all actions. REP-010
requires every record to be a denial and counts repeats individually.

The default thresholds sit one above the catalog's per-minute benign
ceilings. Changing the window leaves the chosen count unchanged. Compare
these three deliberate failures with the examples above.

```sh
python -m tools.count_windows REP-002 --threshold 9
python -m tools.count_windows REP-003 --threshold 53
python -m tools.count_windows REP-003 --window-seconds 1 --threshold 1
```

- The first threshold also matches benign groups. Check `false_groups`
  and `first_false_line` to locate the first crossing.
- The second misses the positive group. Its busiest minute contains 52
  destinations despite a total of 256 across the five-minute plan.
- In the third example both peaks are one. No integer threshold separates
  the two populations, so `threshold_range` is null.

When present, `threshold_range` is inclusive from one above the largest
benign peak through the positive peak for this sample. Check
`first_match_line` against the original plan. Test additional intensities
and seeds before interpreting a range. Synthetic separation establishes
neither a production threshold nor behavior of a deployed parser.

## Find the window range for one threshold

Use `--window-range` to find all positive integer window lengths that
separate the paired groups at your chosen count. This option also works
when the requested test window fails. The command still grades the
requested windows, defaulting to 60 seconds.

```sh
python -m tools.count_windows REP-003 --seed 1337 --seed 42 \
  --intensity low --intensity medium --threshold 11 --window-range \
  --window-seconds 12 --window-seconds 66
```

This example passes from 12 through 66 seconds across all four plans
and three profiles. At 11 seconds at least one positive group falls
short. At 67 seconds at least one benign group reaches the threshold.

The calculation uses the same parsed rows and distinct-value rules as
the requested tests. It finds the shortest elapsed span reaching the
threshold in each group, then adds one second for the open lower edge.
It never pools groups across samples. A larger window cannot reduce a
peak count, so the intersection is one interval or empty.

Read `window_range.status` before using the bounds.

- `available` gives inclusive `minimum_seconds` and `maximum_seconds`.
  The last positive group to qualify sets the minimum. The earliest
  benign crossing sets the first unsafe length, one above the maximum.
  A null maximum means no benign group in these fixtures ever reached
  the count. It cannot establish safety beyond the observed data.
- `conflict` means benign activity reaches the count at a window length
  needed by a positive group or sooner. No length separates all samples.
- `unreachable` identifies the first sample where the entire positive
  group falls short. `field_blocker` withholds bounds when any profile
  fails field validation.

For `available` and `conflict`, inspect `positive` and `benign` for
the limiting samples. Each crossing gives the window length, one-based
`start_line` and `end_line`. Tied samples use request order. Within
a sample, equal benign spans use the lowest finishing source line.
The lines identify the ends of the matching group. Interleaved records
from other groups do not contribute.

## Evidence and exits

The helper verifies the control counts, paired values and disjoint
group keys, then checks every local renderer's endpoints, destination
port, native action and event time against the plan. The counting step
uses parsed rows together. Control labels only identify the expected
group and validate the fixture. Reports include a plan digest and omit
addresses and raw CEF.

Exit 0 means the positive group matched and every benign group stayed
quiet on each selected profile. Exit 1 means a miss, a benign match or
a field blocker. A field fault withholds the range for that profile.
Exit 2 means an invalid request or incomplete comparison. The offline
workflow retains the three low-preset examples under `out/counts/`.

## Compare windows and presets

Repeat a seed, intensity or window option with different values to
compare all combinations. Each plan is rendered once per profile.
The comparison keeps groups separate across plans and tests one count
threshold against each window.

```sh
python -m tools.count_windows REP-003 --seed 1337 --seed 42 \
  --intensity low --intensity medium --window-seconds 1 --window-seconds 60 \
  --window-seconds 300 --threshold 11
```

This example intentionally exits 1. Four plans on three profiles give
12 samples per window. The same synthetic events give different answers.

| Window | Missed samples | Samples with benign matches | Counts separating all samples |
| ---: | ---: | ---: | --- |
| 1 second | 12 | 0 | None |
| 60 seconds | 0 | 0 | 10 to 52 |
| 300 seconds | 0 | 12 | 44 to 256 |

For each window, `lower_bound` identifies a sample with the largest
benign peak. The minimum count is one higher. The `upper_bound` sample
has the smallest positive peak. A tie uses the first sample in request
order. Inspect `results` for the crossing lines and `plans` for the
corresponding seed, intensity and digest. A noisy sample counts once
even when multiple benign groups matched.

A missing or incorrect field on any profile withholds that window's
common range. Inspect the affected sample before drawing conclusions.
A truncated plan invalidates the comparison. Duplicate selectors and
multiple thresholds return exit 2. One plan with one window keeps the
original report shape. A comparison uses `replicant-count-review-1`
and exits 0 only if every sample passes for every window. The offline
workflow saves a passing 60 and 300 second comparison at count 52.
