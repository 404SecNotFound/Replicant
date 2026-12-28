# Check catalog signal values in CI

A destination port can change from one valid number to another while
the CEF layout stays identical. Run the signal gate from an installed
source checkout to compare parsed values with the plan on every row.

```sh
python -m tools.signal_gate
python -m tools.value_review REP-001 --intensity low --seed 1337
```

The first command rebuilds all low presets at seed 1337 with both
controls. It runs [value review](value_review.md) against each local
profile. The second command isolates one technique for investigation.
Neither command needs a collector. Offline regression CI saves
`out/signal-gate.json` even when the comparison finds drift.

Use `--policy PATH` once to select another reviewed file. To require a
specific revision, [pin the reviewed input](regression.md#pin-the-reviewed-input)
with `--expect-sha256`. A mismatch or repeated option returns exit 2
before rendering. `policy_sha256` identifies the bytes checked.

## Read a report

Each field check covers one technique, profile, record family and logical
key. Counts include all controls and all rows beyond the evidence sample.
The reviewed [policy](signal_policy.json) covers 31 techniques on three
profiles, or 230,280 rendered records.

| Result | Reviewed checks | Meaning |
| --- | ---: | --- |
| `matched` | 623 | Every planned value in the check matched its native representation. |
| `unmapped` | 37 | The plan has values but this family has no declared native key on the profile. |
| `not_applicable` | 27 | No planned value exists for this key in this family. |
| `failed` | 0 | A mapped value was missing, invalid or changed. |

The baseline has 1,596,400 individual matches. A pass still leaves the
37 [mapping gaps](mapping_gaps.md) visible. For example, Check Point
lacks a session ID mapping for REP-001 forwarded traffic. To require
every signal for a specific technique, add `--require-all` to its value
review.

- Exit 0 means the gate found a match. Every profile must have at least
  one matched field for each technique.
- Exit 1 means drift. Inspect `differences` for added or removed fields,
  changed native mappings, changed planned counts and value faults.
  For a value fault, `first_fault_line` is one-based within that
  technique's full plan. The report omits raw event values.
- Exit 2 means the check was inconclusive. Fix an invalid policy,
  incomplete plan or unparseable render before drawing conclusions.

## Review an intentional change

The policy lists each `family/field` once. Its `native` object gives
each profile's key or an explicit `null`. Its `planned` object gives
the number of rows supplying this signal per technique. A zero tracks a
field that applies elsewhere in the same mixed plan. Adding a mapping
also triggers review so an obsolete exception cannot stay in the file.

1. Compare the affected plan, profile mapping and parsed field. Check
   [schema drift](schema_drift.md) for layout or action changes and the
   [quality gate](regression.md#enforce-the-offline-ci-policy) for plan changes.
2. For an intentional mapping or plan change, edit just the affected
   entries in a copy. Test it with `python -m tools.signal_gate --policy
   reviewed.json`. The report includes the SHA-256 of the policy bytes.
3. Review the diff alongside the tests and replace the checked-in policy
   only after confirming the new expectations. No policy entry can waive
   a value mismatch on a mapped signal.

A match covers synthetic values under the local translation rules. Some
translations collapse distinct logical actions. Use a [rule report](rule_report.md)
to check grouping and action filters separately. External parsing, delivery
and detection remain untested.
