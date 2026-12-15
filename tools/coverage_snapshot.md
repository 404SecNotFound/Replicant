# Review evidence on the Coverage board

The board has no live SIEM connection. It can open a local, point-in-time
summary of unpacked evidence. Use a trusted checkout and trusted packs.
Replay runs the local generator and reads each artifact. A full catalog
can take several minutes. Preserve the original packs.

```bash
python -m tools.coverage_snapshot manifests/evidence --vendor fortigate --max-days 30 > /tmp/coverage.json
```

Select the matching vendor, go to Coverage, select a technique and choose
the JSON in its Evidence section. Only the current profile is accepted.
The board reads up to 2 MiB locally and clears the snapshot when you
change profiles or select Clear snapshot. Split large collections into
smaller directories. No upload or server-side evidence listing is involved.

## Interpreting the dossier

- Each row represents a single run. Expand it for the seed, original
  statuses and relative report path under the source directory. A plan
  check leaves receipt unmeasured. Local receipt never implies a lab alert.
- The helper compares replay output, artifacts and source components with
  the current checkout. A mismatch, unknown integrity in a legacy pack,
  a future timestamp or exceeding the age limit marks history stale.
  The default limit is 30 days. Regenerate after changing versions. A
  static snapshot cannot see later changes on disk. The clock in the
  browser is used to check age on display.
- Invalid run identities are excluded and counted. Exit 1 means review
  the `invalid` IDs. Exit 2 means the snapshot could not be built. Exit
  0 means the inventory was read, even when evidence failed or was stale.
- Gaps list declared fields the profile lacks for each logical family.
  Review whether a rule needs those fields. No aggregate percentage
  treats unmeasured, parser-only or missing fields as detection coverage.
- The two SCEN-005 plan checks are computed at seed 1337. The first
  checks the assigned VPN address against the start of the path. The
  second requires every share event to originate at the final host.
  These are ordered joins in generated plans, with no claim of a matched
  identity, transmitted scenario or correlated alert.

## Optional private pilot

The independent stages are available only for FortiGate REP-001 with
the checkout pilot helper installed. Without that evidence they remain
unmeasured. Before testing, save a snapshot from the exact checkout
used to generate the paired runs as `baseline.json` alongside the private
pilot files. Retain this baseline with the originals. Follow the
[reference procedure](../docs/detection-specs/REP-001.md) and the pilot
helper's `pilot-review.md` instructions. Obtain the current approved scope
in the same shape as `scope.json` independently.

```bash
python -m tools.coverage_snapshot manifests/evidence --vendor fortigate \
  --pilot /private/pilot --current-scope /private/current.json > /private/coverage.json
```

The helper rechecks both exports. Rule, parser, scope, generator, profile
or contract drift makes the pilot stale. A completed mapping check can
coexist with a missed positive or a benign alert. Keep the snapshot private.
It can contain owner, rule, revision and run IDs. Neither the pilot inputs
nor the snapshot is signed. The owner must confirm provenance and query
completeness. Never substitute the numerical fixture for a lab export.
