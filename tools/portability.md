# Assess a rule's grouping keys across CEF profiles

Use this checkout helper to ask whether two rows that belong together in
a logical field still group together after rendering, and whether distinct
groups stay separate. The helper builds one full plan with both controls,
renders it locally for each profile and parses the CEF. It never sends
events, executes a rule or exports raw field values.

## Find lost distinctions

```bash
python -m tools.portability REP-028 --seed 1337 --intensity low --group-by event:system/act
python -m tools.portability REP-022 --group-by utm:ips/act
```

Both examples deliberately exit 1. At low intensity and seed 1337, the
first plan contains login, edit, addition and deletion events. FortiGate
renames the action field. PAN-OS changes some spellings. Both keep four
groups. Check Point emits one action across all four. In the second plan,
two logical IPS actions map to a single action on PAN-OS and Check Point.
Review other fields in the target parser before porting either rule.

## Identify required adaptations

```bash
python -m tools.portability REP-001 --group-by traffic:forward/rt \
  --group-by traffic:forward/proto --optional traffic:forward/externalId
```

Use logical names as in [field review](field_review.md). Repeat
`--group-by` for each required grouping key. Each key must preserve its
own groups, even when another field might separate the same rows.
The example preserves time and protocol groups. FortiGate renames time,
PAN-OS spells out the protocol and Check Point uses milliseconds.
The optional session ID remains unmapped on Check Point. Optional checks
appear in the report without affecting its verdict.

## Check an action filter

```bash
python -m tools.portability REP-028 --group-by event:system@Edit/FTNTFGTcfgpath
```

This example checks configuration paths on eight edits. It also checks
the native action on **all** records in the family. An action filter must
select a single, distinct native action value. It cannot isolate the edits
on Check Point using the action alone. Use an exact case-sensitive logical
action. Repeat `--vendor` to restrict the profiles being assessed.

## Read the report

| Exit | Verdict | Interpretation |
| --- | --- | --- |
| 0 | `direct` | Required keys and their observed strings match the logical fields. |
| 0 | `adapt` | Grouping survived. Review the reported key, label, value or filter changes. |
| 1 | `blocked` | A required grouping or filter failed. Inspect the affected profile. |
| 2 | `inconclusive` | No rows for a required selector, an invalid request, a truncated plan or unreadable CEF prevented a decision. |

A `collapsed` result means multiple logical values shared a native value.
A `split` means one logical value became multiple native values. Both can
happen with equal group counts. The helper checks both directions and
identifies the first per-row fault using the one-based full plan line.
Counts include only pairs with values and usable labels. An unsupported
mapping is `unmapped`. Blank or absent values are `missing`. Inconsistent
or absent custom slot labels and mislabelled session IDs produce `label`.
A missing or non-unique action representation yields `ambiguous_action`.

This checks equality on the observed sample. A single distinct value
offers little evidence about unseen values. A one-to-one transformation
can still have incorrect values, units or semantics. Verify labels, typed
values, thresholds, time windows, correlations and rule outcomes separately.
Parser-only limitations remain in force. The report leaves delivery and
detection unmeasured.
