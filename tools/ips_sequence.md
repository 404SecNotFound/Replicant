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
| `ordered_pairs` | Pairs satisfying order and the requested span, or order alone if the window is omitted. |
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
