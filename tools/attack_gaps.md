# Prioritize ATT&CK evidence gaps

From an installed source checkout, scan a trusted directory of unpacked
`RUN-*` packs. This reads local files and replays plans. It never sends events.
Use `--also-from` to [include earlier evidence directories](coverage_snapshot.md#review-several-evidence-directories).
Specify the vendor, seed, intensity, transport and age settings once.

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
| `expiring` | With `--warn-days`, repeat a passing pair before its first deadline. |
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
local receipt. A plan alone cannot clear a failed or stale receipt.
Use the newest completion for each dimension, including a run that
became stale. At the same second a verified failure wins, then stale
evidence, then a pass. For example, if a fresh TCP receipt follows
a pass but its capture changes on disk, investigate the stale receipt
before planning another check. It stays out of the missing-check suite.
Other vendors are excluded. `outside_scope` identifies local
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

In inventory mode, exit 0 means the inventory was built, including any gaps. Exit 1 flags
invalid packs that could not be trusted or assigned to a vendor. Exit 2
means an input or configuration error prevented a reliable inventory.
Keep the JSON private because it includes local run IDs.

## Require current evidence for selected mappings

For an automated local check, add `--require-current-focus` and one or
more exact `--focus` IDs. This mode reads evidence only. Run suite
export separately. For example, both of these IDs map to REP-054.

```sh
python -m tools.attack_gaps manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport tcp --max-days 30 \
  --focus TA0009 --focus T1074.002 --require-current-focus
```

Read `focus_check.matches` to see the catalog entries for each ID.
The check counts each entry once across all selected IDs. For example,
T1133 requires both REP-011 and REP-046. Other entries remain visible
in the inventory. Their missing checks or measured failures do not
affect this decision.

| Exit | Decision | Meaning |
|---|---|---|
| 0 | `current` | All matched entries have current, passing plans and local receipts for the selected preset and transport. |
| 1 | `action_required` | Review `focus_check.gaps` for missing, stale or failed entries and `shortfalls` for an unmet time requirement. |
| 2 | `inconclusive` | Check the options, unmapped IDs, invalid packs or suspect clocks and request identities. |

The `current` list includes expiring pairs until their first stale second.
Only a current decision gives `focus_check.expires_at`, the earliest Unix
expiry among selected pairs. A newer plan cannot extend a receipt. Changing
`--warn-days` only changes the warning labels.

Invalid packs, or any run for the vendor with a suspect clock or uncertain
identity, can make selection unreliable. Inspect `invalid`, `unmapped`
and `focus_check.uncertain_runs`. Invalid options can return a top-level
inconclusive verdict without an inventory. A local pass leaves detection
unmeasured. Mappings do not guarantee that every behavior occurs at
the chosen intensity.

### Require time before expiry

A pair that passes now may expire during a change review. Add
`--min-remaining-seconds` to the read-only focus check. For a one-hour
review of T1133, require both REP-011 and REP-046 to stay current for
at least 3,600 seconds.

```sh
python -m tools.attack_gaps manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport tcp --max-days 30 \
  --focus T1133 --require-current-focus --min-remaining-seconds 3600
```

The checker subtracts the review time from the earlier of the plan
and receipt expiry times. A pair with exactly 3,600 seconds left passes.
A pair with 3,599 seconds left is still in `focus_check.current` but
requires action (exit 1). The check cannot extend either deadline.

- `focus_check.minimum_remaining_seconds` records the requested minimum.
  `shortfalls` lists affected pairs once, earliest expiry first. Read
  `seconds_remaining`, `short_by_seconds` and `expires_first` to see
  whether the plan, receipt or both limit the pair.
- Missing, failed and already stale measurements remain under `gaps`.
  An inconclusive inventory withholds the shortfall list. Only a passing
  decision supplies an overall `focus_check.expires_at`.
- Supply a nonnegative integer once. Zero checks current evidence only.
  Omit this option to retain the previous output. Warning labels do not
  change the minimum. The calculation assumes no new failures or changes
  to the evidence or checkout during the review.

## Export the next checks

Add `--write-suite FILE` to generate a [regression suite](regression.md)
for one profile. The inventory still covers all entries. Export takes
one next step per eligible entry, in report order. Missing plans produce
`plan` cases. A passing plan with no matching receipt produces an `ingest`
case. Failed and stale measurements need investigation first. Current
and expiring entries are omitted by default. The exporter never runs the cases.

Choose one transport for the review and all exported ingest cases.
TCP is the default. For a UDP rehearsal, start with an empty directory and
select Collection.

```bash
work=$(mktemp -d)
mkdir "$work/packs"
python -m tools.attack_gaps "$work/packs" --transport udp --focus TA0009 --only-focus \
  --limit 1 --write-suite "$work/plan.yaml" > "$work/before.json"
cat "$work/plan.yaml"
```

After reviewing the YAML, run the plan. Scan its unpacked evidence to
propose the local UDP check. The last scan reads the ingest pack, which
includes a plan measurement too.

```bash
python -m tools.regression --suite "$work/plan.yaml" --out "$work/plan"
python -m tools.attack_gaps "$work/plan/evidence" --focus TA0009 --only-focus \
  --transport udp --write-suite "$work/receipt.yaml" > "$work/next.json"
cat "$work/receipt.yaml"
python -m tools.regression --suite "$work/receipt.yaml" --out "$work/receipt"
python -m tools.attack_gaps "$work/receipt/evidence" --focus TA0009 --only-focus \
  --transport udp --write-suite "$work/rest.yaml" > "$work/after.json"
```

The sample ends with `suite.status` equal to `empty` and no rest file.
For a real review, preserve earlier packs and include all relevant runs in
the directory you rescan. Use a new output name outside any run directory.
The YAML contains case definitions only. Rebuild after changing evidence.

- `--focus` prioritizes entries. Add `--only-focus` to restrict export
  to matching entries. Every requested ID must then have a mapping.
  `--limit N` caps the export at a positive number of cases. Both export
  options require `--write-suite`.
- Plan cases omit transport. Keep the same `--transport` across scans.
  An ingest pack for the other transport falls outside the selection.
  Repeating the option returns 2. To repeat existing measurements across
  transports use the [refresh planner](coverage_snapshot.md#export-a-refresh-suite).
- Run a suite only after exit 0 and status `written`. Check `cases` and
  `remaining` for the selected scope. An empty queue can coexist with
  failures or stale packs. Review the inventory even when no file is written.
- Invalid packs withhold the entire suite and return 1. Incompatible
  options or a destination error return 2. Discard any incomplete output
  after an I/O error. Existing files are never replaced.

## Renew passing checks by ATT&CK mapping

To review which checks expire in the next week, add `--warn-days 7`.
The inventory still includes gaps. To export only the passing pairs
due for renewal, add `--expiring-only` with a new suite path.

```sh
python -m tools.attack_gaps manifests/evidence --vendor fortigate \
  --seed 1337 --intensity low --transport udp --max-days 30 --warn-days 7 \
  --focus TA0009 --only-focus --expiring-only --write-suite collection.yaml
```

This command selects Collection. If no eligible pair exists, it returns
an empty queue without creating a file. To rehearse with the fresh
receipt in the previous example, use its evidence directory and a
31-day warning period. Review any generated YAML before running it.

- The warning option selects `replicant-attack-gaps-2`. Each passing
  measurement gets an `expires_at` Unix second. The last second of the
  configured age limit still counts as current. The next second is stale.
  Use zero warning days to see deadlines without early warnings. Omit
  the option for the original inventory format.
- A passing pair expires when the first of its plan and receipt expires.
  A newer plan alone cannot renew a receipt. The entry is `expiring` if
  its deadline falls within the warning period, including the boundary.
  `next_pair_expiry` covers all passing pairs in the inventory, even
  outside the export focus. It is null when none qualify.
- The renewal suite has one local ingest case per expiring pair on the selected transport.
  That case checks plan and receipt together. Focus matches come first,
  then the earliest deadline and finally catalog ID. The normal
  `--limit`, `--only-focus`, destination and invalid-pack checks apply.
  Failed, missing and stale entries never enter this suite. Without
  `--expiring-only`, export still proposes missing checks only.
