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

## Review several evidence directories

Keep each regression output intact. Supply its `evidence` directory as
the first input or add it with `--also-from`. For example, to check a
receipt across three runs and see when its status changed, use

```bash
python -m tools.scorecard out/first/evidence --also-from out/second/evidence \
  --also-from out/third/evidence --technique REP-011 --history-days 7
```

`coverage_snapshot`, `scorecard`, `attack_gaps`, `refresh_plan` and
`validation_report` all accept this option. Each reads only immediate
`RUN-*` packs in trusted directories. The same vendor and age settings
apply to all directories. No files are copied. Look up a relative report
path in the original directory containing that run ID.

Directory order gives no preference to a run. The usual measurement
times and tie rules apply across all packs. Missing or unreadable
directories, two references to the same directory, or duplicate run IDs
(even across vendors) stop the review with exit 2. Resolve duplicates
before retrying. Individual malformed packs still appear as invalid.
Pilot inputs remain separate.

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

## Verify plan measurements

For current plan and ingest packs, the reviewer uses the entire replay
even when the evidence sample is smaller. It counts positive and negative
events separately. Each count must match both `planned_control_counts`
and `emitted_control_counts` in the completed manifest, including zeros.
A dropped record at the receiver can still produce a real receipt failure.

The reviewer reruns the plan evaluator and compares check IDs, statuses
and plan dimensions, including presence and separation of controls.
An unsupported comparison must stay `not_run`. An omitted check,
a changed decision or an invented check excludes the pack even if the
total event count and file digests agree. Matching failures remain
visible. The same checks apply to previously current evidence used in
scorecard history. Preserve a contradictory pack and regenerate it from
the original settings. These checks cannot prove the origin of a file.

## Check loopback send statistics

For a current ingest pack, the target must be `127.0.0.1` with a port
from 1 through 65535 and the recorded TCP or UDP transport. The six
`send_stats` counters must be present and nonnegative. Compare `sends`
with the manifest's rendered count. Each send carries a nonempty frame.
A zero-send run cannot report transmitted bytes.

- UDP has no retry path. A completed run has zero errors, reconnects
  and resends. The number of oversized datagrams can be as high as the
  send count. A size warning alone cannot determine delivery.
- TCP has no UDP size warnings. Each successful reconnect accounts for
  one resend and one successfully sent record. Failed attempts can add
  more errors before the record goes through. A completed TCP run with
  errors must show a recovery.

A contradiction excludes the pack even if its artifact hashes match.
The same checks apply when reconstructing previously current results
for scorecard history. Preserve questionable packs and rerun the
selected validation. The receiver's own count, payload and field checks
still determine delivery. A successful retry cannot establish receipt.

## Optional private pilot

The independent stages are available only for FortiGate REP-001 with
the checkout pilot helper installed. Without that evidence they remain
unmeasured. Before testing, save a snapshot from the exact checkout
used to generate the paired runs as `baseline.json` alongside the private
pilot files. Retain this baseline with the originals. Follow the
[reference procedure](../docs/detection-specs/REP-001.md) and the
[private review instructions](../docs/detection-specs/pilot-review.md).
Obtain the current approved scope in the same shape as `scope.json`
independently from the lab owner. The snapshot, scorecard and report
exit 2 if the two paths refer to the same file, including through
symbolic or hard links. A separate file can have identical contents.
The tool cannot verify who approved it or distinguish a copy from a
fresh approval. Confirm the deployed revisions before review.

```bash
python -m tools.coverage_snapshot manifests/evidence --vendor fortigate \
  --pilot /private/pilot --current-scope /private/current.json > /private/coverage.json
```

The snapshot, scorecard and validation report read each scope once.
If the two valid scopes differ, both pilot results are `stale` with
reason `scope`. The tools skip the pilot baseline, manifests and exports
in that case. Missing or invalid scopes still give exit 2.

For matching scopes, the reviewer uses the same approved observation
allowance to check both exports. Keep the whole directory unchanged
during review. An incomplete
[final send record](../docs/detection-specs/pilot-review.md#check-final-manifests)
cannot establish parsing or rule coverage. A positive observation overlapping
the benign start or event anchor leaves the pair inconclusive. So do
missing, unknown or mismatched syslog formats or header time zones.
The baseline must be a FortiGate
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

For automatic checks against original packs, [generate a scorecard](scorecard.md).
It reports the earliest expiration across selected local checks and any
requested private pilot. It can flag a deadline before evidence goes stale.
For a [timeline of local changes](scorecard.md#review-regressions-and-recoveries),
keep the original packs. The scorecard rechecks expired results that
could affect the selected window.

## Plan a targeted refresh

From a source checkout, point the planner at the directory containing the
unpacked `RUN-*` folders. It reads those packs again using the same replay,
age and consistency checks as Coverage. It never sends events, runs the
suggested commands, rewrites a pack or deletes history.

```sh
python -m tools.refresh_plan manifests/evidence --vendor fortigate --max-days 30
```

Read the JSON by action. Exit 0 means the represented standard requests
are current. Exit 1 means there is work to review. Exit 2 means no matching
evidence was found or the inventory could not be built.

| List | Next step |
|---|---|
| `refresh` | Inspect `history` for the run IDs, age, version, plan, changed component names and artifact names behind each recommendation. Review the `argv` array before repeating the validation. |
| `investigate` | The latest measurement has a verified failure. Inspect its report and individual checks before repeating anything. |
| `current` | A current pass already covers this request. Its stale predecessors stay in `history`. |
| `review` | Resolve future timestamps, legacy recipes, changes to the manifest or result, and custom settings manually. The CLI may be unable to reproduce that request. |
| `invalid` | Inspect the original pack by ID. The planner cannot reliably assign these packs to a request or even a vendor. |

Within the selected vendor, a request groups one technique, intensity,
seed, tier and transport. TCP, UDP and plan checks are separate.
Select the latest completion even if it became stale. Within one second
a verified failure takes precedence, then stale evidence, then a pass.
A strictly newer pass can clear a refresh suggestion. An uncertain
request identity or a future clock requires manual review. Custom
settings stay separate from standard requests.

### Export a refresh suite

Use `--write-suite` to turn repeatable requests into a
[regression suite](regression.md). The planner only writes the YAML.
Choose a new file outside run folders and inspect the JSON before running it.

```sh
python -m tools.refresh_plan manifests/evidence --vendor fortigate \
  --warn-days 7 --write-suite refresh.yaml --limit 25
```

Exit 1 is expected when action is required. Check for `suite.status`
equal to `written` and review the cases. Then run the selected requests
in a fresh directory.

```sh
python -m tools.regression --suite refresh.yaml --out out/retest
```

- The suite places stale requests first, then expiring passes in deadline
  order. Each case keeps the vendor, preset, seed, tier and original
  loopback transport. The runner creates new evidence under `out/retest/evidence`.
  Add the new evidence directory with `--also-from` before the next batch.
- `cases` counts exported requests. `remaining` counts eligible requests
  beyond the limit (1 to 500, default 500). Only `--also-from` can repeat.
- Current passes, known current failures and manual review items stay
  outside the suite. An invalid pack withholds the whole export
  (`withheld`). An empty queue gives `empty`. Neither writes a file.
  Option or destination errors return 2. Discard any partial file on error.

### Plan ahead of expiry

Add `--warn-days` to get a deadline for each latest verified measurement
and a list of passing requests to repeat soon. For a seven-day warning
on evidence with a 30-day age limit, run the following command.

```sh
python -m tools.refresh_plan manifests/evidence --vendor fortigate \
  --max-days 30 --warn-days 7
```

- `expires_at` is the first stale Unix second, one second after the full
  age limit. `next_expiry` is the earliest of those deadlines, including
  verified failures. It is null when none apply.
- `expiring` lists passes due within the warning period, earliest first.
  A deadline exactly seven days away qualifies here. Each entry retains
  the measured result and a suggested `argv`. Inspect the command and add
  the intended evidence directory before running it. A new report alone
  cannot extend a deadline.
- An expiring pass leaves `current` and triggers exit 1. At expiry its
  request moves to `refresh`. Failures stay in `investigate` until stale
  or replaced. They never receive an early renewal command. A fresh plan
  cannot clear a warning on a TCP or UDP receipt.
- Use `--warn-days 0` to see deadlines without early warnings. A negative
  period exits 2. Supplying a warning period selects `replicant-refresh-2`.
  Omit the option to keep the original `replicant-refresh-1` format.

This inventory cannot identify techniques that were never run or recover
extra assertions from a regression suite. Rerun the original suite when
you need those assertions.

For example, if the receipt matcher changed for an earlier
low-preset REP-011 TCP run, its suggestion has this form. This example
adds an explicit evidence directory so the next scan can see the new pack.

```sh
replicant validate REP-011 --vendor fortigate --intensity low --seed 1337 \
  --tier ingest --transport tcp --evidence-dir manifests/evidence
```

Use the same checkout with default validation settings. Plan commands
render locally. Ingestion commands use a local loopback receiver. After
reviewing the new measurement, rerun the planner and rebuild Coverage.
A new run cannot renew a lab observation. Pilot review and live detection
remain outside this inventory.
