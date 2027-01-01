# Review the REP-001 pilot privately

This source-checkout tool compares two independent lab exports to the
[REP-001 specification](REP-001.md) and the two final run manifests.
The lab owner must establish the provenance of the exports, enable the
rule, check clocks and isolate rule state. A fixture pass only tests the
review procedure. No live rule result is recorded here.

## Before collecting evidence

1. Use the FortiGate default entities and the 15-minute medium preset,
   seed 1337, original plan pacing, speed 1, current anchor and synthetic
   marking. Follow [runbook section 4](../../tasks/lab-test-runbook.md).
   Use a build that records per-control counts. Legacy runs lack that evidence.
2. Create a private directory outside the checkout. If using the
   [Coverage board](../../tools/coverage_snapshot.md#optional-private-pilot),
   save the FortiGate checkout snapshot as `baseline.json` in that directory
   before either run. Also record the approved owner, lab, deployed rule
   ID and revision, parser and revision,
   and observation allowance in `scope.json`. Set the two booleans to true
   only after checking clocks and isolating state. This is an example.

```json
{
  "owner": "fixture-owner",
  "revision": {
    "lab": "fixture-lab",
    "parser": "fixture-parser",
    "parser_revision": "2",
    "rule_id": "fixture-rule",
    "rule_revision": "3"
  },
  "settle_seconds": 600,
  "clocks_checked": false,
  "state_isolated": false
}
```

3. The allowance must cover ingestion and rule scheduling after the final
   event or run end, whichever is later. Let the positive query complete
   before starting the benign run. Keep the original records and query
   receipts separately. Copy the final manifests to `positive.manifest.json`
   and `negative.manifest.json` in this directory. Both runs must name
   the same collector and use the same UDP, TCP or TLS transport.
   Both final manifests must record the same `syslog_format` (`rfc3164`
   or `rfc5424`) and `syslog_timezone` (`utc` or `local`).
   A blank target, dry run or file output leaves the manifest check
   inconclusive even if the counts agree.
4. For coverage, scorecard or report output, ask the lab owner to
   confirm the currently deployed revisions in a separate scope file.
   Keep the recorded `scope.json` intact. A link to it is rejected and
   a copy alone cannot establish current approval.

## Inventory the pilot files

From the checkout, run a read-only inventory on the private directory.
An empty or absent directory lists the five missing inputs. Add the
second option when you have a separate owner-approved current scope.

```bash
python -m tools.pilot_inventory /private/pilot
python -m tools.pilot_inventory /private/pilot --current-scope /private/approved.json
```

The inventory reports a `ready` count, the status of each expected file
and all `outstanding` items in collection order. The optional sixth item
is labelled `current_scope`. Output excludes paths, file contents, hashes
and lab identifiers. The tool writes no files and makes no SIEM requests.

| Status | Next check |
|---|---|
| `missing` or `unreadable` | Locate the original regular file and confirm it can be read. |
| `invalid` | Check the JSON schema and duplicate keys. |
| `incomplete` | Verify the scope prerequisites, terminal send record or export completion flag. |
| `same_file` | Obtain an independent current approval. A link to the recorded scope cannot establish approval. |
| `mismatch` | Reconcile the scope, control, run ID or revision against the originals. |
| `unchecked` | Resolve the scope first. The file exists but its contents were left unopened. |
| `ready` | The file passed the inventory checks available for it. |

Exit 2 means the inventory is inconclusive. Resolve outstanding items
and repeat. Exit 0 means `ready_for_review`. Run `tools.rep001_pilot` next
on the same originals with the agreed scope and limits. A structurally
complete export can contain a missed alert. The inventory leaves plan
replay, timing, receipt, parsed fields and rule outcomes to that review.
For coverage, keep the separate current approval and pre-run baseline
in addition to the five pilot inputs.

## Check final manifests

Keep the original final record for each control. If the review stops at
`manifest`, check the preset, run ID, timing, control counts and any
reported issues.

Use the original generated run ID, for example `RUN-20250616T010101Z-a3f9c1`.
It needs a valid UTC date and time and six lowercase hexadecimal digits.
Both manifests must name the same nonblank Replicant version. A malformed
ID or blank version stops the review at `inputs` even if the exports repeat
the same value. The ID timestamp identifies the run. Use the recorded
observation times for query boundaries and evidence age.

| Issue | What the final record must show |
| --- | --- |
| `final_state` | Explicit `status` of `done`, `partial` false, `error` null, recorded `speed` of 1 and a positive rate. The last `updated_at` must equal `ended_at`. |
| `collector_endpoint` | The recorded host and port have a transport suffix matching the run. |
| `marker_attestation` | Replicant recorded the forced synthetic marker or its default for that collector host. |
| `send_stats` | Sends equal planned and rendered counts, with at least one byte per record in total. Errors, oversize records, reconnects and resends must all be present and zero. |

If an older record lacks these details, preserve it and repeat the pair.
Never fill gaps by copying values from another run. The sender counters
describe local delivery attempts. Check receipt independently.

## Check the JSON inputs

Use one value per key in every JSON object, including nested events, alerts,
revisions, manifests, worksheet designs and decisions. A second `alerts`
key could hide a benign alert. Keep all alerts in one array. Preserve the
originals and repeat the export if fields conflict. A pilot review with
duplicate keys reports `DuplicateKey`, the file name and an inconclusive
verdict. The worksheet also stops without scoring ambiguous inputs.

## Plan an observation window

After each run, check the minimum search interval from the checkout.
The first command needs only `scope.json` and `positive.manifest.json`.
Run the second after completing and isolating the positive search and
finishing the benign run.

```bash
python -m tools.rep001_windows /private/pilot positive
python -m tools.rep001_windows /private/pilot negative
```

All times are inclusive Unix seconds. Start the search at or before
`latest_query_start` and cover at least `earliest_observed_through`.
That bound includes the approved allowance after the later of the last
planned event and run end. An end before the last event requires review.
Use the actual query bounds in the export.

- Exit 1 (`waiting`) shows `seconds_remaining`. Wait and check again.
- Exit 0 (`elapsed`) means the allowance has elapsed. Verify ingestion,
  search completeness and rule state independently.
- Exit 2 (`inconclusive`) gives a check stage. Inspect the original files,
  scope and clocks before relying on a window.

The positive run's `earliest_negative_start` assumes the query ends at
the minimum bound. If it finishes later, both the benign start and its
event anchor must be strictly after the **actual** positive
`observed_through` second. This local calculation reads neither export,
contacts no collector and always reports `detection` as `not_run`.

## Normalize the independent exports

Create `positive.json` and `negative.json` from the SIEM. Times are integer
Unix seconds. This deliberately incomplete example cannot pass.

```json
{
  "revision": {
    "lab": "fixture-lab",
    "parser": "fixture-parser",
    "parser_revision": "2",
    "rule_id": "fixture-rule",
    "rule_revision": "3"
  },
  "run_id": "RUN-20260616T010101Z-123456",
  "query_start": 1781571661,
  "observed_through": 1781571661,
  "complete": false,
  "raw_count": 1,
  "events": [
    {"run_id":"RUN-20260616T010101Z-123456","src":"10.20.30.139",
     "dst":"203.0.113.224","dpt":8080,"proto":6,"eventtime":1781571661,"out_bytes":832}
  ],
  "alerts": []
}
```

- Use actual export metadata for the revision. Count raw records by marker
  before parsing. Include every parsed event with its marker, source,
  destination, destination port, protocol number, mapped event time and
  outbound bytes. Do not populate missing values from the plan.
- Include every matching alert. Each object requires `alert_id`, `rule_id`,
  `rule_revision`, `run_id`, `src`, `dst`, `dpt` and `fired_at`. Only link a run
  when the source records support that link. An empty array requires a
  completed search. Keep `complete` false for gaps, query errors, truncation,
  unresolved attribution or a partial export.
- Run from the checkout with the project installed.

```bash
python -m tools.rep001_pilot /private/pilot > /private/review.json
```

Exit 0 means the supplied data matches the paired expectation. Exit 1
indicates a measured failure at receipt, mapping or rule evaluation.
Exit 2 means the available evidence is inconclusive. Inspect each side
separately when one failed. The review checks the start against the anchor
within five seconds, reconstructs fields from the local generator and
compares event multiplicity. At the observation stage, `started` and `ended`
record each manifest's run times in Unix seconds. The query can finish later.
The report includes the first positive alert delay from
the eighth event, the minimum sample in this spec. Unrelated or out-of-window
alerts require review. SHA-256 digests identify inputs but cannot authenticate
them. Keep the report private along with the source files.

## Check the current pilot scope

Before applying a historical result to today's configuration, ask the
owner to supply a separate, currently approved file using the same
schema as `scope.json`. Keep both files private. Run from the checkout.

```bash
python -m tools.rep001_pilot /private/pilot --current-scope /private/approved.json --max-days 7
```

The reviewer checks the owner, lab, rule and parser identities and
revisions, settling time, clock check and state isolation. It validates
both scopes before opening manifests or exports. Matching values allow
the usual evidence checks to proceed. JSON formatting and key order
may differ. Keep the full report's `current_scope_sha256` with the
approved record. A separate file and digest cannot prove approval.

A mismatch exits 2 with `stage` set to `current_scope`. The `issues`
list names changed fields without their values. `same_file` means the
paths refer to the same file, including via a link. `invalid_current_scope`
means the supplied file was missing, unreadable or invalid. With
`--actions-only`, resolve the scope issue before investigating a rule.
Keep the original evidence intact. Collect a fresh pair if the approved
configuration changed.

Omit the option to review only the recorded settings. Matching scopes
cannot refresh an old run. Set an age limit separately. The Coverage
workflow also requires the pre-run baseline for component checks.

## Set pilot acceptance limits

Agree on limits with the lab owner before the review. From the checkout,
supply any combination once per option. For example, to require evidence
at most seven days old, a first alert within 60 seconds and no repeats,
run the following command.

```bash
python -m tools.rep001_pilot /private/pilot --max-days 7 --max-delay-seconds 60 --max-positive-repeats 0
```

| Option | Inclusive maximum |
| --- | --- |
| `--max-days` | Positive whole days of 86,400 seconds since the earlier run end. A later query cannot renew it. `checks.age.expires_at` is the first stale second. |
| `--max-delay-seconds` | Seconds from the eighth positive event to the earliest matching alert. Zero requires an alert in the same second. |
| `--max-positive-repeats` | Additional distinct positive alerts after the first. Zero allows one alert in total. |

With limits, `measured_verdict` preserves the paired result and `verdict`
drives the exit code. Review `checks` for each requested limit. Missing
measurements stay null. A missed positive, benign alert or earlier measured
failure still fails (exit 1). An inconclusive pair stays inconclusive.
A stale pass requires fresh runs (exit 2), even when the old delay or
repeat count exceeded a limit. A current pass exceeding either limit
fails (exit 1). Passing every requested check exits 0.

Use whole nonnegative values for delay and repeats. Invalid ranges and
repeated options stop the review before it reads private inputs. Omitting
all limits preserves the original output. These limits apply only to this
invocation. Coverage and scorecard checks still require their own current
scope and baseline. Keep the review and source records private.

### Check the planned sign-off time

Add `--valid-through "$sign_off_epoch"` to a review with `--max-days`.
Use the last Unix second the evidence must cover. For example, a review
with `checks.age.expires_at` of 1,800,000,001 covers a sign-off at
1,800,000,000. One second later it falls short. A future sign-off time
does not move the review clock or permit future observations.

`checks.sign_off` reports the requested second, `covered` and
`short_by_seconds`. Both measurements are null without a complete pair.
An otherwise passing result that expires too soon exits 2. A current
delay or repeat failure still exits 1. An already stale pair follows
the existing age policy. Omit the flag to check only the present time.

Use a single deadline at or after the current second. A past deadline,
repeated option or missing age limit stops the review before it opens
private files. With `--actions-only`, a current pair that expires too
soon gets a renewal action with the shortfall in seconds. The planned
timestamp stays private.

## Prioritize repairs

Run the same private pilot review with `--actions-only` to get an
ordered list of recommendations and a verification step for each. Use
the agreed acceptance limits for both reports. For example, run this
command from the checkout.

```bash
python -m tools.rep001_pilot /private/pilot --max-days 7 --max-delay-seconds 60 \
  --max-positive-repeats 0 --actions-only
```

The command returns `verdict`, `measured_verdict` and `actions`. The
exit code is unchanged. With no limits the two verdicts agree. A passing
pair has an empty action list. The output omits identifiers and paths.
It can still disclose counts and control outcomes. Keep it private.

| Priority | Resolve first | How to proceed |
| --- | --- | --- |
| 1 | Evidence and attribution | Fix invalid settings, incomplete records, observation windows, receipts, mapping or alert identity. A stale pair needs fresh observations. |
| 2 | Rule outcome | Investigate a verified missed positive or benign match after restoring valid evidence. Retest both controls. |
| 3 | Alert quality | Check ingestion lag, scheduling and repeated matches against the configured limits. |

For example, if two benign receipts are missing and the positive run
missed its alert, reconcile the receipt gap first. The positive miss
remains visible. A reused alert ID invalidates joint attribution, so
resolve that before acting on either control. When a pair is stale,
the plan holds timing and repeat advice until a fresh pair is available
and preserves any measured rule failure.

Use the full private report for run identifiers and evidence digests.
The action list proposes checks only. It never edits exports, runs a
query or changes a rule.

## Diagnose a failed or incomplete pair

Read the positive and negative reports separately. Check `stage` first.
A null `matched` means the tool could not assess the rule for that run.
Keep the original files intact while investigating.

| Stage | What to check |
| --- | --- |
| `current_scope` | Confirm the current owner-approved file and inspect the changed field names before reusing evidence. |
| `inputs` | Check the indicated file and field path. Array positions start at zero. Unknown keys are hidden. |
| `pair` | Check `issues` for `duplicate_run`, `collector_mismatch`, `version_mismatch`, `syslog_format`, `syslog_timezone` or `overlapping_runs`. Verify the original settings and timing before repeating the pair. |
| `plan` | Compare the preset, counts and matching checkout. An `entity_summary` issue means the recorded pools differ from the default summary used for replay. Repeat the pair with default entities before diagnosing a parser fault. |
| `observation` | Read every entry in `issues`. Verify run and revision identity, the completeness flag, clocks, run end and both query bounds. For a short window, `shortfall_seconds` is the gap between the required deadline and the supplied observation end. Extend the search and obtain a complete export. |
| `receipt` | `receipt_delta` equals raw count minus rendered count. A negative number flags missing receipts. A positive number flags excess receipts. Check marker scope and collection before investigating parsing. |
| `mapping` | Compare `exact_rows`, `missing` and `unexpected` with the counts below. Review the named fields in the original export. |
| `rule` | The observations passed the earlier checks. Inspect the matching alert count and any measured positive delay. |

The positive `observed_through` second is inclusive. It must precede
**both** the benign manifest's `started_at` and its `anchor_epoch`.
For example, if the benign run starts at 12:00:00 and its anchor is
12:00:05, positive observation must finish by 11:59:59. An overlap
or missing or inconsistent header settings leaves the pair
inconclusive and prevents worksheet creation. Keep the original
timestamps and settings intact.

The manifest records pool sizes, resolver and parent names. It omits
individual host addresses. A matching summary alone cannot verify the
address pools. The reviewer still compares every exported event with
the reconstructed plan. A summary mismatch also prevents the query
planner from suggesting observation times.

**Mapping counts include repeated rows.** Exact matches plus missing rows
equal the plan count. Exact matches plus unexpected rows equal the parsed
count. `duplicate_excess` counts copies beyond the planned multiplicity.
For a wholly unexpected row, only copies after its first occurrence count
as duplicates.

`field_differences` compares the frequency of each field's values independently.
For example, one incorrect byte value produces one missing and one unexpected
`out_bytes` value. Losing an entire row can affect every field. Swapping two
timestamps between different rows can leave the field counts unchanged and
still fail the complete-row check. In that case verify which fields belong
together. The counts cannot identify the cause by themselves.

## Compare normal and Replicant-assisted review

This optional checkout tool scores decisions on one noisy, owner-approved
LogRhythm detection using authorized synthetic REP-001 evidence. It reads
private files only. The lab owner supplies both rule revisions and verifies
their provenance. It cannot measure a review until both methods have made
their decisions.

### Prepare one private packet

1. Before collecting decisions, record the reference and intentionally
   weakened test revision in `design.json` outside the checkout. For example,
   `{"reference_revision":"3","weakened_revision":"4"}`. Use the actual
   revision strings. Keep this key and the scoring output from reviewers.
2. Assign the revisions to `a/` and `b/` in either order. Each directory
   contains the five files described above. Use byte-identical final
   manifests for the same two synthetic runs. Both isolated revisions must
   see the same records, lab, parser, rule identity, query windows and
   deadlines. Every alert ID must be distinct across the packet.
3. The reference must match the intended case and stay quiet for the
   complete benign window. The weakened copy must miss the intended case,
   alert on the benign lookalike, or both. An incomplete export or parsing
   failure in either pair prevents scoring.
4. Create a separate **synthetic test copy** of one `positive.json` at
   `gap.json`. Remove one or more rows from `events`, set `complete` to
   `false` and `alerts` to `[]`. Leave the raw count and other metadata
   unchanged. Preserve the originals. This copy tests how a reviewer
   treats missing telemetry. Never use it as a lab observation.
5. From the checkout, create two blank forms in a fresh private directory.
   Check each exit status. The forms identify the packet by a digest of
   all twelve files. Changing even whitespace invalidates prior forms.

```bash
packet=/private/rep001
python -m tools.rep001_review "$packet" --form normal > "$packet/normal.json"
python -m tools.rep001_review "$packet" --form assisted > "$packet/assisted.json"
```

### Record decisions independently

Give both reviewers the same evidence and case expectations. Keep their
answers separate until both forms are complete. Use the team's normal
review process for one. For the assisted review, include the time to run
`python -m tools.rep001_pilot` on each revision directory and interpret
its output. Record any prior familiarity with the data or differences in
reviewer experience alongside the results.

For each revision, enter `started_at` and `decided_at` in Unix seconds.
Use `match`, `quiet` or `inconclusive` for the observed `positive` and
`negative` outcomes. Record `approve` or `withhold` as the decision.
Enter the time the regression was first identified as `flagged_at`, or
leave it null if none was identified. Use the same outcome vocabulary
for the separate `gap` case. Keep the method and digest unchanged.

```bash
python -m tools.rep001_review "$packet" > "$packet/comparison.json"
```

A catch requires the correct observations on the weakened revision,
a flag during the review and withheld approval. The reference needs
correct observations and approval without a flag. The missing data case
must be inconclusive. The report keeps time to sign-off and time to
withhold separate. It subtracts assisted seconds from normal seconds
for each revision only when both reviewers got every decision right
and timed their two decisions separately. Supply `--form` only once.

### Compare decision times

Read `timing.status` before comparing speed. When it is `comparable`,
`timing.normal_minus_assisted` reports two differences in seconds.

- `seconds_to_flag` compares how soon each reviewer identified the
  regression after starting that revision.
- `decision_seconds` compares the sum of the two decision durations.
  It excludes idle time between reviews. Time to flag is already part
  of the review and is never added again.

Positive values mean the assisted review took less time. Negative values
mean it took longer. A tie gives zero. For example, two 80-second normal
decisions and two 50-second assisted decisions give a 60-second difference.
If both reviewers flagged the regression after 20 seconds, the difference
in time to flag is zero.

When the two intervals for one method overlap, `overlapping_methods` lists
that method. Decisions may touch at a boundary and either revision may
come first. The two reviewers may work concurrently. An incorrect answer
(`incorrect`) or overlapping intervals (`overlap`) leave both the timing
differences and `normal_minus_assisted_seconds` null. Correctness and
individual times remain available. Incorrect answers take precedence
when both issues apply.

Exit 0 means the requested form or score was produced. Check
`caught_regression` and `all_correct` for each method. Exit 2 means the
evidence or forms could not be scored. File hashes identify records but
cannot authenticate them or the reported times. One comparison cannot
establish SIEM performance or general productivity gains.
