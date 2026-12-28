# Detect changes in the rendered CEF schema

From an installed source checkout, compare the current local renderers with
the [reviewed baseline](cef_schema.json).

```bash
python -m tools.schema_drift
```

The offline regression job runs the same command on matching pull requests,
the Monday schedule and manual dispatch. Inspect `schema-drift.json` in the
synthetic regression artifact. The check reads no historical evidence or
live logs. It opens no sockets and leaves delivery and detection unmeasured.

## Read the differences

The checker builds each low preset once at seed 1337 with both controls.
It parses **every** rendered line on all three profiles, including events
beyond the archive sample. A group is a profile, technique, logical family
and logical action. For example, `paloalto/REP-028/event:system@Edit` is
distinct from logins in the same family.

| Change | Review |
| --- | --- |
| `added_group`, `removed_group`, `row_count` | A family, action or preset population changed. Check the plan and the catalog entry. |
| `added`, `removed` | A key appeared or disappeared for the group. Check for a rename and review dependent fields. |
| `presence` | A field or one of its observed representations changed frequency. Check the before and after counts. |
| `type` | A key changed representation. Check for blank values, time units, text, unsigned decimal strings or IP addresses. |
| `label`, `literal` | A custom slot label, header identifier, device version or native action changed. Check the relevant profile reference. |
| `combination` | Individual counts agree but fields or representations no longer occur together on the same rows. |

The baseline stores one copy of each distinct layout and the number of times
each group produced it. It retains CEF version, vendor, product, device
version, signature ID, native actions and custom slot labels as literals.
Other fields use observed string shapes. A digit-only ID may be classified
as unsigned decimal even when the target parser treats it as a string.
Timestamps must normalize to the planned whole second using the profile's
unit. A missing or malformed CEF record can prevent a reliable comparison.

Exit 0 means the layouts and counts match. Exit 1 reports drift requiring
review. Exit 2 means the comparison was inconclusive, including invalid
or ambiguous input and a candidate path that already exists. Both nonzero
results fail the workflow. These checks cannot establish vendor behavior,
semantic equivalence of same-shaped values or a live detection.

The report includes `baseline_sha256` for the exact input bytes. To
[pin the reviewed input](regression.md#pin-the-reviewed-input), pass
`--expect-sha256` with the previously approved baseline digest.
Use each option once. A mismatch or a repeated option returns exit 2
before rendering or writing any file.

## Review an intentional change

```bash
dir=$(mktemp -d)
python -m tools.schema_drift --write-candidate "$dir/candidate.json" > "$dir/diff.json"
```

The comparison still returns 1 on drift. The candidate is written only to
a new file. The report gives `candidate_sha256` for the bytes written,
including the trailing newline. Use `--baseline FILE` to compare against an alternate trusted
baseline. Repeated JSON keys, duplicate layouts and incompatible presets
are rejected. CI never writes a candidate.

Review every affected key and group, compare the renderer and golden
lines, and document the reason for the change. If the change is intended,
review the candidate file in the same PR as the renderer update. Keep
the previous baseline until the differences have been explained. Recheck
the [offline quality policy](regression.md#enforce-the-offline-ci-policy)
and refresh evidence affected by component changes separately.
