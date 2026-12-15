# Use a synthetic role lookup

A firewall event can name an address without telling a rule which machines are
approved for that activity. From a checkout with Replicant installed, export a
CSV before generating events with the default entity model.

```bash
mkdir -p out
python -m tools.asset_roles REP-052 > out/distribution.csv
replicant validate REP-052 --tier plan --intensity low --json
```

The CSV columns are `technique,address,role`. Use it in an isolated offline
test of a rule that joins its own parsed events to asset data. Each lookup
applies only to the selected synthetic case. Keep it separate from production
allowlists. The tool writes no events and contacts no collector.

| Case | Join on | Role |
|---|---|---|
| REP-006 | Destination | Known external destination |
| REP-024 | Inbound destination and outbound source | Approved proxy |
| REP-028 | Administrator login and change source | Management host |
| REP-052 | Write source | Distribution server |
| REP-054 | Push destination | Backup server |

An address absent from this file has no listed role for this case. Absence
alone cannot classify an event. Evaluate both controls and check that the
behavior is present. For REP-006, some positive destinations can also appear
in the lookup. Evaluate the set reached by each source.

The CLI and web validation paths use the same synthetic pools to check the
plan. REP-024 reserves the last internal host before the relay draw. A seed
that formerly chose that host as the positive relay can produce a different
plan. Compare relay timing at whole-second resolution.

REP-012 and REP-023 also check timing and destination assignments. Neither
gets a lookup that would disclose its class from its destination network.
The low REP-012 preset has one host per side. Its control separation remains
`not_run` without independent service context. The fleet presets check host
counts and timing against the shared period. These results provide no evidence
of a production role assignment or a live alert.

Evidence recipes record a digest of the relevant role pools and the checker.
Replay uses default entities. Custom Python inventories may therefore produce
role drift even when the selected event addresses happen to agree.
