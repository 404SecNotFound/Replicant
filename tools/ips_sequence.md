# Check REP-022 stage order across CEF profiles

Run from a source checkout to measure how much event time a correlation
window needs to contain one alert from each stage in order on one pair.
The tool builds both controls and parses every locally rendered CEF row.
It opens no sockets and reports counts and native field names without raw
events, addresses or observed signature values.

```sh
python -m tools.ips_sequence --seed 1337 --intensity high
python -m tools.ips_sequence --seed 1337 --intensity low --window-seconds 1061
python -m tools.ips_sequence --seed 1337 --intensity low --window-seconds 1060
```

At low intensity and seed 1337, two pairs contain all three stages.
Only one has them in order. The shortest complete subsequence spans
1,061 seconds. The second command therefore passes and the third exits
1. The window is inclusive. Repeat `--vendor` to restrict the profiles.

## What contributes to a match

1. Check the plan and its matched reversed control using the
   [Tier 0 contract](../docs/offline-detection-validation.md). An incomplete
   plan or invalid control leaves the result inconclusive.
2. Compare native identifiers, names, severity, time, direction and both
   endpoints to the plan, including the noise rows. Verify custom field
   labels and normalize Check Point milliseconds to seconds.
3. Identify stages from the parsed signature ID, name, severity and
   direction using REP-022's synthetic vocabulary. The grouping and
   ordering calculation never reads control labels or the private stage
   marker. Outgoing records swap endpoints so the fifth stage at high
   intensity joins the same pair. The two highest stages share a severity.
4. For each pair, look for at least one record per stage in strictly
   increasing event time. A tie cannot advance the sequence. Retain the
   latest viable start for each prefix to find the shortest complete span.
   Compare the resulting pairs with the planned target.

The test makes no assumption that an action filter is portable.
Check Point combines both IPS outcomes but still exposes the sequence
fields in this synthetic sample. Use the [rule report](rule_report.md)
to check a separate requirement on `utm:ips/act`.

## Read the results

| Field | Meaning |
| --- | --- |
| `minimum_seconds` | Shortest complete span on the expected pair before applying the window. |
| `ordered_pairs` | Pairs satisfying order and all requested timing limits. |
| `other_ordered_pairs` | Matching pairs outside the expected target. |
| `all_stages_pairs`, `reverse_pairs` | Pairs with all stages in any order, and pairs with a complete reversed sequence. Both check the whole sample independent of the time limit. |
| `outgoing_rows` | All outbound alerts including controls. |
| `faults`, `first_fault_line` | Invalid field counts and first one-based plan line. An invalid profile receives no timing estimate. |

Exit 0 requires exactly the expected match and one reverse control on
every selected profile. Exit 1 means a comparison failed. Exit 2 means
the inputs or CEF could not support the comparison. Offline regression
CI runs the high preset and retains `ips-sequence.json`.

The span describes this synthetic sample only. It cannot establish a
production threshold, external parser behavior, delivery or detection.

## Compare seeds and presets

Repeat an option with different values to compare the full combination
of seeds, presets and profiles. Each profile parses each plan once.
A comparison checks the reversed control and all other pairs over the
whole plan before testing the requested total windows.

```sh
python -m tools.ips_sequence --seed 1337 --seed 42 \
  --intensity low --intensity medium --intensity high \
  --window-seconds 1061 --window-seconds 1524
```

This command exits 1 because the shorter window misses three samples.
Each cell below is the shortest span in seconds for that seed and
preset. All three profiles give the same result.

| Seed | Low | Medium | High |
| ---: | ---: | ---: | ---: |
| 1337 | 1,061 | 741 | 635 |
| 42 | 1,524 | 1,038 | 870 |

The smallest inclusive window that catches all 18 samples is the largest
of these individual minima. All three low-preset profiles at seed 42
appear in `limiting_samples`. To reproduce that result, look up the
plan digest and inspect `stage_lines` in the selected profile. Here the
three stages occur on lines 9, 16 and 28 of the plan's CEF, in order.
Only one shortest sequence is shown per profile.

- Read `plans` for the measurements before applying a total window. A
  field or control blocker withholds the common minimum and all window
  comparisons. An incomplete plan makes the entire request inconclusive.
- Read `windows` for how many samples matched and which ones missed each
  limit. Omitting the windows measures the common minimum alone.
  Exit 0 requires every requested window to work on every sample.
- The comparison uses `replicant-ips-windows-1`. One seed, one preset
  and at most one total window keep the original report format.
  Duplicate selections, negative seeds and nonpositive windows exit 2.

The offline workflow retains `ips-windows.json` for the 1,524-second
boundary in this example. A different seed can require a longer span.

## Limit time between stages

Set one positive `--max-gap-seconds` to cap the time between consecutive
stages. The cap is inclusive. Events from other pairs and unrelated rows
do not reset the clock. All gaps and the total window must hold on the
same strictly increasing sequence.

```sh
python -m tools.ips_sequence --seed 1337 --intensity low \
  --max-gap-seconds 560 --window-seconds 1061
```

In this sample, lines 5, 15 and 28 span 1,061 seconds but have a
573-second gap. Lines 5, 18 and 28 meet both limits with gaps of 560
and 501 seconds. Reducing the gap limit to 559 blocks the match even
with a longer total window.

- `minimum_gap_seconds` is the smallest possible maximum gap on the
  target before imposing a total window. It can come from a longer chain.
- `minimum_seconds` is the shortest span under the requested gap cap.
  Inspect `stage_lines` and `stage_gaps_seconds` to see that chain. With
  `gap_too_short` there is no such chain and the span is null.
- For several samples, the same cap applies before comparing windows.
  A blocked sample withholds the common span and window results.
  Reverse controls still cover the whole sample. Omitting the cap keeps
  the original reports.
