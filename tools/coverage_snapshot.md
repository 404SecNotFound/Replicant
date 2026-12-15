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
  static snapshot cannot see later changes on disk. The board uses
  whole Unix seconds and keeps checking age while open and when the
  tab resumes. A result stays current through the last second of the
  limit. A snapshot dated more than five minutes ahead of the browser
  clock is stale. Check the clock before relying on any age.
- A Replicant version mismatch also marks the run stale, even if the plan
  reproduces exactly. For otherwise current packs the helper checks the run
  interval, counts, core plan checks and verdict against the manifest.
  Loopback receipt requires a local target, send statistics and measured
  count, payload and field checks. An actual delivery failure stays visible.
  Contradictory claims go in `invalid`. These are consistency checks on
  trusted files. They cannot authenticate the observations.
- A change to the syslog emitter, receiver or receipt matcher marks
  loopback history stale under `components`. This includes earlier 1.1
  loopback packs missing the new fingerprints. Plan-only evidence
  stays independent of the transport. Rebuild the snapshot after updates.
- Once the snapshot expires, both plan joins are stale. Regenerate it
  to recompute the joins. Each run ages from its own completion time.
  Rebuilding the snapshot cannot renew an old run. Expand a stale row
  to inspect the original result or repeat the validation for new evidence.
- The board rejects duplicate run IDs, an ID that is both listed and
  excluded, and a run newer than the snapshot without an age warning.
- Invalid run identities and malformed replay recipes are excluded and
  counted. Duplicate JSON keys in local results or manifests also exclude
  the run. Duplicate keys in either pilot scope or the pilot baseline
  stop snapshot creation with exit 2. A complete 1.1 recipe must agree with the intact manifest on
  the run request, even when another control produces identical events.
  See [replay checks](../docs/offline-detection-validation.md#deterministic-replay).
  Exit 1 means review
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
[reference procedure](../docs/detection-specs/REP-001.md) and the
[private review instructions](../docs/detection-specs/pilot-review.md).
Obtain the current approved scope in the same shape as `scope.json`
independently.

```bash
python -m tools.coverage_snapshot manifests/evidence --vendor fortigate \
  --pilot /private/pilot --current-scope /private/current.json > /private/coverage.json
```

The helper rechecks both exports. The baseline must be a FortiGate
coverage snapshot with a matching checkout key and an `as_of` time no
later than either run start. A missing or late timestamp leaves a
completed pilot stale. Preserve the original pre-run baseline. If it
was never captured, collect a new baseline and repeat the pair.

The pilot's `ended` timestamp is the earlier of the two run completions.
It sets the age limit. The earlier query completion (`observed`) is kept
for reference. Older snapshots with only `observed` can still show local
runs. Regenerate them with the original files to check pilot age. A stale
pilot can give a reason of `age`, `baseline`, `components` or `scope`.

Rule, parser, scope, generator, profile or contract drift makes the
pilot stale. A completed mapping check can
coexist with a missed positive or a benign alert. Keep the snapshot private.
It can contain owner, rule, revision and run IDs. Neither the pilot inputs
nor the snapshot is signed. The owner must confirm provenance and query
completeness. Never substitute the numerical fixture for a lab export.
