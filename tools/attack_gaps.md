# Prioritize ATT&CK evidence gaps

From an installed source checkout, scan a trusted directory of unpacked
`RUN-*` packs. This reads local files and replays plans. It never sends events.

```sh
python -m tools.attack_gaps manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport tcp --max-days 30 \
  --focus TA0009 --focus T1071.004
```

These are the default preset and age settings. An empty directory gives
the initial backlog. The report lists each Replicant entry once. A repeated
`--focus` moves exact tactic, technique or sub-technique matches to the
front of their priority group. A parent ID does not select its children.
`unmapped` lists requested IDs absent from this catalog. Verify those
IDs independently against the ATT&CK release your team uses.

## Work the list in order

| Priority | Decision |
|---|---|
| `failed` | Open the named run report and investigate the failed measurement. |
| `stale` | Inspect the stale reasons, review changed components or artifacts and repeat the affected check. |
| `missing_plan` | Validate the technique at the selected preset. |
| `missing_receipt` | The plan passed. Check local receipt for the selected transport. |
| `current` | Both local checks passed. Review any limits on interpreting the result. |

For example, after reviewing a missing plan for the Collection entry,
run the following local checks and regenerate the backlog.

```sh
replicant validate REP-054 --tier plan --vendor fortigate --intensity low --seed 1337
replicant validate REP-054 --tier ingest --transport tcp --vendor fortigate --intensity low --seed 1337
```

The tool uses [Coverage replay and age checks](coverage_snapshot.md).
It includes default-anchor, full-preset runs with both controls and no
parameter overrides. A matching ingestion run measures both plan and
local receipt. A plan alone cannot clear a failed receipt. The newest
current measurement for each dimension wins, with failures first on a
timestamp tie. Without current evidence, the latest stale record explains
the gap. Other vendors are excluded. `outside_scope` identifies local
runs for other presets, transports or custom requests.

`totals` counts distinct catalog entries. `tactics` counts memberships, so
its counts overlap. `techniques` maps each ATT&CK technique ID back to all
its catalog entries. Mappings apply to the whole catalog entry. Some
sub-techniques only appear at particular intensities. A mapping alone
does not establish that a behavior occurred at the selected preset.

Review `field_gaps` for logical signals unavailable in each renderer
family. A mixed plan can carry a field in one family only. The report
keeps parser-only limitations visible even after a local pass. No
percentage is assigned to live coverage. Detection stays `not_run`.

Exit 0 means the inventory was built, including any gaps. Exit 1 flags
invalid packs that could not be trusted or assigned to a vendor. Exit 2
means an input or configuration error prevented a reliable inventory.
Keep the JSON private because it includes local run IDs.
