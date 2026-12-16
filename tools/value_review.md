# Check catalog signal values across profiles

Run from an installed source checkout. The helper builds one deterministic
plan with both controls. It renders every event for each profile and parses
the CEF locally. The JSON omits raw values. No collector or SIEM is contacted.

```bash
python -m tools.value_review REP-001 --intensity low --seed 1337
python -m tools.value_review REP-001 --intensity low --seed 1337 --require-all
python -m tools.value_review REP-028 --require-all
```

The first check passes on 98 events per profile. Check Point has no
declared session ID mapping for forwarded traffic. The second check
therefore exits 1. The third passes because only 12 of the 14 events
have a planned configuration path. Each login still contributes to
the action, user, source and time checks.

Use the [catalog signal gate](signal_gate.md) to run all low presets
and flag changes to planned counts or native mappings in CI.

## What gets compared

The report covers the union of held and varied fields in the catalog
entry. A field contributes to `planned` on every row where the plan
supplies it. Each family has separate counts. An absent family or a
signal missing from all positive events makes the review inconclusive.

| Signal | Comparison |
| --- | --- |
| Time | Check the vendor header and native key. Compare whole seconds. Check Point uses milliseconds with no fractional second allowed. |
| IP addresses | Parse the address and compare it to the planned address. |
| Protocol | Match Palo Alto names for TCP, UDP and ICMP. Numeric protocols must fit in one byte. |
| Ports, DNS transaction IDs, counters, durations and numeric IDs | Parse unsigned ASCII decimal values. Ports and transaction IDs must fit in 16 bits. |
| Actions and IPS severity | Compare the profile's native action and the expected severity spelling, including Check Point’s `Very-High` for critical. |
| Other text | Match the planned value exactly after local CEF parsing. |

Custom slots such as `cn1` must have the expected label. A native action
may combine several logical actions. For example, Check Point uses
`Accept` for several configuration changes. Matching that translation
does not establish that a rule can distinguish the individual changes.

## Interpret a result

- `matched` counts equal values. For a failed comparison inspect
  `first_fault_line` in the full plan and the `faults` counts. A missing
  or blank value is `missing`, a bad type, label or timestamp format is
  `invalid`, and a different parsed value is `changed`.
- `unmapped` means planned values exist without a declared native key.
  `not_applicable` means no row in that family supplied a planned value.
  Neither counts as a match.
- Exit 0 requires at least one matched signal per profile and no failed
  comparisons. Exit 1 indicates a blocked profile, including any unmapped
  planned signal when using `--require-all`. Exit 2 means the review could
  not be completed, including a truncated plan or malformed CEF.

This measures local rendering of planned signals. It cannot tell whether
the plan includes every field a rule needs. Use [field review](field_review.md)
for explicit requirements and [parser checks](parser_check.md) to compare
an independent offline export on a supported reference. Parser-only
limitations still apply. Delivery and detection stay `not_run`.
