# Test a DNS threshold across samples

Run from a source checkout with Replicant installed. This tool builds
fresh synthetic plans, renders their CEF in memory and checks the local
parser on every line. It does not send events or make DNS queries.
For an independent parser export, use the [single-plan DNS review](parser_check.md#review-dns-conditions).

## Compare two seeds

```sh
python -m tools.dns_samples REP-016 --seed 1337 --seed 42 --min-nx-ratio 0.4825
python -m tools.dns_samples REP-020 --seed 1337 --seed 42 --history-seconds 3000
```

These are the two low-intensity examples checked in offline CI. Both
pass at the stated boundaries. They illustrate how another sample can
change a tuning decision.

| Low preset | Seed 1337 | Seed 42 | Both samples |
|---|---:|---:|---:|
| Highest passing NXDOMAIN share threshold | 0.5025 | 0.4825 | 0.4825 |
| Shortest passing history in seconds | 1,440 | 3,000 | 3,000 |

For REP-016, change the ratio to `0.5`. The positive stream still
matches at seed 42, but the mixed stream misses the threshold.
For REP-020, try `2999` seconds. At seed 42 the known name on line
202 now looks new because its primer observation on line 21 falls
outside the lookback.

## Read the limits

- Each entry in `samples` identifies a seed, preset, event count and
  plan digest. The `profiles` checks compare every required field with
  the same typed plan. A parser fault withholds that sample's DNS score
  and the common range. Fix the reported field or row first.
- After all profiles agree with the plan, `dns_review` scores the
  normalized data once. Profiles rendering the same plan do not add
  independent samples. The tool never joins traffic from different plans.
- For REP-016, `common` intersects the passing ranges. The upper limit
  is inclusive. `upper_samples` lists each limiting window. An eligible
  benign window can impose a strict lower limit. Check `lower_inclusive`
  and `lower_samples` before using the boundary. The default ratio is
  0.25 and the accepted range is zero through one.
- For REP-020, `common.minimum_history_seconds` is the longest of the
  sample minima. `limiting_samples` gives the relevant primer and
  evaluation lines when a known name sets that minimum. The lookback
  must be a positive integer. The default is 30 days.
- A null `common` can also indicate that no single setting separates
  the controls. Inspect each sample for missed conditions or false
  contacts. A failed trial can still give a usable alternative range.

## Expand the comparison

```sh
python -m tools.dns_samples REP-020 --seed 1337 --seed 42 \
  --intensity low --intensity medium --vendor fortigate --vendor checkpoint
```

This compares four plans on two profiles each. Repeat `--seed`,
`--intensity` and `--vendor` for distinct values. Defaults are seed
1337, low intensity and all three profiles. High intensity checks all
rows, including those beyond the saved evidence sample.

Exit 0 means the requested setting passed every selected check. Exit 1
reports a parser or condition failure. Exit 2 signals an invalid request
or incomplete evaluation. Bounds apply only to the generated samples.
They cannot establish production thresholds, delivery or live detection.
