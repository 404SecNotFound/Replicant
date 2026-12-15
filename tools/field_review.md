# Check a rule's field requirements across profiles

Run `python -m tools.field_review` from an installed source checkout. Pick
the logical fields your rule requires and those you only use for context.
The helper builds one synthetic plan, renders matching records for every
profile, and reads each native CEF key with the local parser. It does not
send events, read a production log or contact a SIEM.

## Compare a mixed stream

```bash
python -m tools.field_review REP-018 --intensity low --seed 1337 \
  --require event:vpn/FTNTFGTtunnelip --require event:system/duser \
  --require traffic:forward/dst --optional event:vpn/dst
```

Use the logical family and field name from the catalog vocabulary, in
the form `log_type:subtype/field`. The family must belong to this entry.
Use each selector once and require at least one. At the default low
preset and seed 1337, the example checks two VPN records, four system
records and four forwarded sessions.

| Logical selector | FortiGate | Palo Alto | Check Point |
| --- | --- | --- | --- |
| `event:vpn/FTNTFGTtunnelip` | `FTNTFGTtunnelip` | `PanOSPrivateIPv4` | `office_mode_ip` |
| `event:system/duser` | `duser` | `duser` | `duser` |
| `traffic:forward/dst` | `dst` | `dst` | `dst` |

The destination on a VPN record is optional here and has no mapping.
A destination on a forwarded session cannot satisfy a VPN requirement.
Use the native names to define [regression suite checks](regression.md#check-fields-on-a-mixed-stream)
for a profile. Confirm field meaning, data types and units in the target
parser separately.

## Interpret a gap

```bash
python -m tools.field_review REP-028 --require event:system/FTNTFGTcfgpath
```

This example deliberately exits 1. Each profile carries a configuration
path on 12 of 14 records. The two login records lack that field. Inspect
`missing_by_action` before making the path mandatory for an entire family.
This breakdown uses logical actions from the synthetic plan.

## Require fields for specific actions

```bash
python -m tools.field_review REP-028 --intensity low --seed 1337 \
  --require event:system@Edit/FTNTFGTcfgpath \
  --require event:system@Add/FTNTFGTcfgpath \
  --require event:system@Delete/FTNTFGTcfgpath \
  --require event:system@login/duser --optional event:system/FTNTFGTcfgpath
```

This passes on all three profiles. Each action has its own denominator
(8 edits, 3 additions, 1 deletion and 2 logins). The optional family
check still reports both missing paths. Read `actions_by_family` for the
actions present in the full plan, including controls and unselected families.

Use one exact, case-sensitive logical action after `@` for either flag.
The filter uses the plan before vendor translation of the action. Omit
`@ACTION` for all actions in that family. Counts can change with the seed
and preset. A required action with zero rows makes the review inconclusive,
even if other actions passed. No wildcards or comma lists are supported.

## Read the results

- `complete` means every matching row had a nonblank parsed value.
  `missing` means at least one did not. Check `present`, `rows` and the
  one-based `first_missing_line` in the full plan, including other families.
- `unmapped` means the profile has no declared native key for that family.
  No value check was possible. `no_rows` means the preset did not exercise
  the selected family or action. Optional gaps remain visible without blocking the review.
- Exit 0 requires every required field to be complete on all profiles.
  Exit 1 means a required field was missing or unmapped. Exit 2 indicates
  an inconclusive review, including an absent required family or action, a truncated
  plan, malformed CEF or invalid selectors. Inconclusive takes precedence.
  Inspect the per-profile results when available.

The report includes the plan digest, preset and transferability limits.
All applicable rows are checked, including rows beyond the evidence pack
sample limit. No raw values are included. Presence cannot establish value
correctness, enrichment or rule execution. Delivery and detection stay
`not_run`. For value checks on supported references, use the
[parser comparison](parser_check.md).
