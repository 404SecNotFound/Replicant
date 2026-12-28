# Check parsed fields against a synthetic plan

Use this checkout tool to find field loss, time conversion errors and
incorrect values before testing a rule. It reads files locally. Each
comparison uses the typed events in a replayed plan as the expected values.
All reports carry `detection: not_run`. The reviewer also verifies the
[control counts and plan checks](coverage_snapshot.md#verify-plan-measurements)
against the full replay. A contradiction makes the review inconclusive
before any field comparison.

To check every catalog entry's held and varied fields on a freshly
generated plan, use [cross-profile value review](value_review.md).
It requires no evidence pack or independent parser export.

## Try it without a lab

From a checkout with Replicant installed, generate two synthetic VPN events
and check the CEF with Replicant's own parser.

```sh
replicant validate REP-011 --tier plan --vendor fortigate --intensity low \
  --seed 1337 --evidence-dir out/parser --json > plan.json
pack=$(python -c 'import json, sys; print(json.load(sys.stdin)["evidence_path"])' < plan.json)
python -m tools.parser_check "$pack" --local
```

Expect two matched rows. The offline regression workflow retains the
low-preset plans and `fields.json` for each reference and renderer.

## Check plan and export freshness

Add `--max-days N` to limit reliance on old evidence. With `--local`,
the plan manifest's completion time sets the deadline. With saved
exports also supply one `--observed-at` per file, in the same order as
the files. Use the actual observation times in Unix seconds.

```sh
python -m tools.parser_check "$pack" --local --max-days 30
python -m tools.parser_check "$pack" --export parser.json --max-days 30 \
  --observed-at "$OBSERVED"
python -m tools.parser_check "$pack" --compare baseline.json candidate.json \
  --max-days 30 --observed-at "$BASELINE_TIME" --observed-at "$CANDIDATE_TIME"
```

Read `age.inputs` for each clock. `age.expires_first` lists all inputs
sharing the earliest deadline. `age.expires_at` is the first stale
second, one second after the oldest observation reaches the maximum
age. Replaying a plan, changing file dates or producing a full render
cannot extend the deadline. The operator attests to the export times.
Synthetic event times do not measure observation age.

The top-level `verdict` controls the exit status. An expired pass becomes
inconclusive (exit 2). A measured fault still fails (exit 1). Read
`measured_verdict` for the original result, including any DNS, count or
session review. Use a positive maximum, valid plan timestamps with time
zones and positive export times through the review second. Ambiguous
sources, invalid times or a missing export time with an age limit prevent
a score. Omit both timing options for the original undated comparison.

## Check a sampled plan

A pack retains at most 10,000 records. If the plan is larger, supply a
separate full render. This example uses the default offline anchor and
marker settings. Use a fresh directory because the file sink overwrites
its destination.

```sh
dir=$(mktemp -d)
replicant validate REP-016 --vendor fortigate --tier plan --intensity high \
  --seed 1337 --evidence-dir "$dir" --json > "$dir/plan.json"
replicant run REP-016 --vendor fortigate --intensity high --seed 1337 \
  --controls both --no-send --to-file "$dir/full.cef"
python -m tools.parser_check "$dir"/RUN-*/ --local --full-cef "$dir/full.cef"
```

Expect 12,800 matched rows and a `sample_count` of 10,000. The tool
checks the retained typed events and CEF at their original positions.
It also checks every byte of the separate file against a fresh render
of the replayed plan, including the final LF. Use the same vendor, seed,
intensity, controls, anchor and any parameter overrides. Keep the pack
unchanged. This measures parser behavior on a reproducible new render.
It cannot recover missing historical observations.

For an offline export, give your parser only `"$dir/full.cef"` and run
the same check with `--export parser.json` in place of `--local`. Use the
full file's SHA-256 and original line numbers, including rows outside
the sample. The report identifies `input` as `full_render` or `pack`.
`telemetry_sha256` identifies the parser input. `sample_sha256` always
identifies the pack's `telemetry.cef`.

## Check a parser revision

For an unsampled pack, give your offline parser only `telemetry.cef`. Keep the
one-based line number attached to each input through parsing. Write one
JSON object using the parser's observed output. Never fill gaps from
`telemetry.json` or infer line numbers from output order. Use a non-sensitive
parser name and revision because the report repeats both.

This example deliberately drops line 2 from the two-event run above. Save
it as `dropped.json` to check how the tool handles missing rows.

```json
{
  "parser": "synthetic fixture",
  "parser_revision": "v1",
  "telemetry_sha256": "65d97a4aae8a49771507da4a86b0ac3f9adb609541e3f2a8661c905470b42ea5",
  "complete": true,
  "events": [
    {
      "line": 1,
      "fields": {
        "eventtime": 1752586800,
        "src": "198.51.100.233",
        "duser": "adoe",
        "reason": "login-success",
        "tunnelip": "10.20.30.100",
        "srccountry": "Genovia"
      }
    }
  ]
}
```

```sh
python -m tools.parser_check "$pack" --export dropped.json
```

Expect exit 1, one matched row and `"missing_lines": [2]`. For your own
export, use the SHA-256 of the exact bytes the parser received, including
line endings. Set `complete` to true only if the parser processed the whole
input and you exported all output. Leave dropped rows out and preserve
duplicate rows. If processing stopped early or the export is partial, set
`complete` to false.

## Normalized fields

Use these exact keys. Every reference includes `src` and `eventtime`.

| Reference | Additional fields |
|---|---|
| REP-001 | `dst`, `dpt`, `proto`, `out_bytes` |
| REP-011 | `duser`, `reason`, `tunnelip`, `srccountry` |
| REP-016 | `dst`, `dpt`, `proto`, `qname`, `rcode` |
| REP-020 | `dst`, `dpt`, `proto`, `qname` |

Use JSON integers for Unix seconds (`eventtime`), destination port (`dpt`),
protocol number (`proto`) and `out_bytes`. Other values are strings. An
omitted key, null or blank string counts as missing. See the
[renderer mappings](../docs/detection-specs/README.md#normalize-event-time-and-protocol).
Check Point `rt` must represent exact whole seconds after conversion from
milliseconds. Read `cs4` as the supplied country only when `cs4Label` is
`Source Region`. These synthetic tags cannot establish GeoIP accuracy.

## Read the result

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | pass | Exactly one matching row for each input line, including the expected value types. |
| 1 | fail | A measured difference. Inspect `missing_lines` and `duplicate_lines`, then each field's `missing`, `changed` and first affected line. Field counts use only lines with one row. |
| 2 | inconclusive | Evidence cannot support a comparison. Check the reason and regenerate the plan or export as needed. |

Use a trusted unpacked, passing tier 0 pack with a current 1.1 recipe,
matching version and components, and a complete parser input. A sampled
pack alone or a different full render returns exit 2.
Unsupported references, mismatched digests, unknown fields or line numbers,
ambiguous JSON keys and invalid exports also leave the comparison inconclusive.

Keep parser output private. The report omits raw values. Hashes help catch
file drift. They do not authenticate the pack or the export. A local pass
checks Replicant's synthetic rendering and parsing together. A supplied
export measures only the reported fields for that input. Neither mode
establishes live collector receipt or rule behavior.

## Compare parser revisions

Give two revisions of the same offline parser identical CEF bytes. Keep
the original source line numbers in each [export](#check-a-parser-revision).
The tool checks both against one replayed plan.

```sh
python -m tools.parser_check "$pack" --compare baseline.json candidate.json
```

Use `--full-cef` for sampled plans just as for a single export. The two
complete exports must identify the same parser, distinct revisions and
the same verified input digest. Incompatible or incomplete evidence
returns 2 without a comparison.

Read `baseline` and `candidate` for their individual scores and export
hashes. Each entry under `changes` gives a source line, a field and the
two statuses. The special field `row` measures whether that source line
produced exactly one record.

| Group | Meaning |
|---|---|
| `newly_broken` | Previously correct, now missing, duplicated or changed |
| `recovered` | Previously incorrect, now correct |
| `persistent` | Incorrect in both revisions, even if the failure changed |
| `unassessed` | One side has a field fault and the other has no unique row to check |

If line 1 regains its source address while line 2 loses it, the report
shows both changes even when the total stays flat. `regression` is true
when any check is newly broken. A missing row cannot earn a field recovery.
The exit code follows the **candidate**. A persistent fault still exits 1
even with `regression: false`. A fully corrected candidate exits 0.

To try a recovery with the two-line example above, copy `dropped.json` to
`restored.json`, set `parser_revision` to `v2` and append this synthetic
row to `events` in that copy.

```json
{
  "line": 2,
  "fields": {
    "eventtime": 1752588600,
    "src": "203.0.113.73",
    "duser": "adoe",
    "reason": "login-success",
    "tunnelip": "10.20.30.223",
    "srccountry": "Wadiya"
  }
}
```

Run `--compare dropped.json restored.json` to see one recovered row.
Reverse the files to see one newly broken row and exit 1. Use actual
observations for a parser review. The example only exercises the checker.

## Review DNS conditions

Use `--dns-review` with one complete REP-016 or REP-020 plan and either
`--local` or `--export`. Choose an unmodified preset with both controls.
For REP-016 high also give the [full render](#check-a-sampled-plan).
The tool checks every parser row before evaluating the draft conditions.

```sh
mkdir -p out/dns
for id in REP-016 REP-020; do
  replicant validate "$id" --vendor fortigate --intensity low --seed 1337 \
    --tier plan --evidence-dir "out/dns/$id" --json > "out/dns/$id.json"
  python -m tools.parser_check "out/dns/$id"/RUN-*/ --local --dns-review
done
```

Start with a new directory. Read `parser_verdict` first. A parser fault
returns exit 1 and withholds `dns_review`. A complete parse with a missed
condition or a benign match also returns 1, with the measurements in
`dns_review`. Exit 0 requires both checks to pass. Incomplete evidence,
unsupported options, repeated thresholds or `--compare` with this flag return 2.

### REP-016 response clusters

The [draft](../docs/detection-specs/REP-016.md) uses one hour from the
plan anchor. The checker verifies one source and checks all responses
together. It also measures each stream in isolation using the plan only
to separate the two populations. A match requires at least 50 distinct
failed labels, an NXDOMAIN share of at least 0.25 and mean label entropy
of at least 2.8 bits per character. Each distinct failed label contributes
once to the mean. This fixture varies the leftmost label under fixed
synthetic suffixes. That convention does not generalize to public suffixes.

The positive and mixed streams must match and the benign stream must
remain quiet. To test the effect of a stricter share, run this deliberate
failure. The low preset at seed 1337 has 188 failures in 200 positive
responses and 201 failures in 400 mixed responses. Only the isolated
positive stream clears 90%.

```sh
python -m tools.parser_check out/dns/REP-016/RUN-*/ --local --dns-review --min-nx-ratio 0.90
```

Read `passing_nx_ratio` even on a failed condition. Each window's
`eligible` flag checks label count and entropy alone. The smaller
eligible positive or mixed share sets the inclusive upper bound.
If the benign window also meets both fixed conditions, its share is a
strict lower bound. Otherwise zero is allowed. A null interval means
no share threshold separates these controls. For low seed 1337, try
`--min-nx-ratio 0.5025` and then `0.5026`. The second loses the mixed
window. These bounds describe this exact fixture.

### REP-020 first contacts

The [draft](../docs/detection-specs/REP-020.md) learns complete DNS
names across all hosts. It ignores case and a final dot when grouping
after the exact parser check. The last five minutes are scored separately
after a five-minute pause. A contact requires an unseen name queried by
at most two hosts. Each novel name has a known counterpart at the same
time from the same host. `known_queries_from_other_hosts` counts queries
for names seen in the primer only from another host.

Change `--history-seconds` to test retention. The lookback includes its
lower boundary and excludes the evaluation interval. The expected names
always use the complete primer. The default is 30 days, limited to the
available fixture. This example excludes the whole primer and incorrectly
counts the paired known name. Inspect `first_false_line` in the source file.

```sh
python -m tools.parser_check out/dns/REP-020/RUN-*/ --local --dns-review --history-seconds 300
```

Use `minimum_history_seconds` to find the shortest passing lookback.
The tool measures from the start of evaluation to the most recent
primer observation of each known name that could trigger a false
contact. The longest such interval sets the minimum. Inspect
`limiting_pair.primer_line` and `evaluation_line` in the original CEF.
Names never queried again do not set the minimum. If no known name
needs retention the minimum is one second and the pair is null.
A missed novel name leaves both null since retention cannot fix it.

CI checks both low presets and the full high REP-016 input on all three
profiles. These measurements exercise parser-only fixtures. They establish
no registration age, reputation, delivery or deployed rule behavior.

## Check session membership

An unchanged session count can hide a record moving between groups.
Use `--session-review` to check the membership of each session in a
single complete REP-005, REP-014 or REP-017 preset. Request both controls
without parameter or duration overrides. REP-017 supplies positive rows
only. Use REP-014 to exercise repeated sessions across both populations.

```sh
dir=$(mktemp -d)
replicant validate REP-014 --tier plan --vendor paloalto --intensity low \
  --seed 1337 --evidence-dir "$dir" --json > "$dir/plan.json"
python -m tools.parser_check "$dir"/RUN-*/ --local --session-review
```

The local example checks 240 records in two repeated sessions. For the
high preset provide [the complete CEF render](#check-a-sampled-plan).
The local parser reads FortiGate `externalId` or PAN-OS `cn1` with the
`SessionID` label. The Check Point profile lacks a native mapping. Its
local check exits 1 with missing identifiers. An [idle timeout](mapping_gaps.md#check-a-common-timeout-across-samples)
can group some samples without establishing a native identifier.

To check a parser's grouping, keep the original input lines in a
[complete export](#check-a-parser-revision) and run the following command.

```sh
python -m tools.parser_check "$dir"/RUN-*/ --export parsed.json --session-review
```

Supply `src` and `dst` as strings, and `spt`, `dpt`, `proto` and
`eventtime` as integers. Include `session_id` from the parser as
a nonblank string or an integer. Use one type throughout. Labels can be
opaque and differ from the plan. Preserve missing values. Never copy
identifiers from the answer key. Keep parser and revision names
non-sensitive.

- `network_verdict` and `matched` cover the tuple and whole-second
  event time on each original line. Missing or duplicate rows and
  incorrect fields stop the grouping review.
- Under `session_review`, missing identifiers or inconsistent types
  withhold group counts. Otherwise `split_sessions` counts planned
  sessions assigned multiple parser labels. `merged_groups` counts
  parser labels shared by several planned sessions. The first source
  line pair for each fault helps locate the records without exposing
  labels. Either fault fails the review even if totals agree.
- `separation` checks distinct sessions. `continuity` checks repeated
  observations within a session. With only singletons, continuity stays
  `not_exercised` even on a passing separation check.

The usual exit codes apply to the overall verdict. A pass establishes
grouping only within the supplied plan. Native identifier provenance,
cross-run joins, live receipt and detection remain unverified.

### Compare session membership across revisions

Use two complete exports from distinct revisions of one parser on the
same verified input. Labels can differ between revisions.

```sh
python -m tools.parser_check "$dir"/RUN-*/ --session-review --compare before.json after.json
```

Read each revision's `session_review` first. Then inspect `session_changes`
for pairs of lines that belong together in the plan but were separated
(`split`), or belong apart but were joined (`merge`). Each unordered pair
counts once. Each category shows `newly_broken`, `recovered` and
`persistent` pair counts and the first example by ending line, then
starting line. A grouping change can affect many pairs. A new fault sets
`regression` even when another pair recovers and totals stay flat.

The candidate must pass for exit 0. Any candidate fault exits 1, including
persistent faults. If a network or ID check prevents comparison,
`session_changes` is null. A passing candidate with an unassessable
baseline exits 2. In these cases `regression` is unknown (null) unless
the line-level network comparison establishes a new fault. No session
labels appear in the report.

## Check count thresholds

Use `--count-review` to test REP-002, REP-003 or REP-010 on a complete
passing plan pack with both controls, an unmodified preset and no duration
override. Check the local CEF first, then run the same comparison with
`--export parsed.json` in place of `--local` for a normalized parser export.

```sh
dir=$(mktemp -d)
replicant validate REP-003 --vendor fortigate --tier plan --seed 1337 \
  --intensity low --evidence-dir "$dir" --json > "$dir/plan.json"
python -m tools.parser_check "$dir"/RUN-*/ --local --count-review \
  --threshold 11 --window-seconds 60
```

Include exactly `src`, `dst`, `dpt`, `proto`, `eventtime` and `action` in
each export row's `fields`. Use the integer and line conventions above.
Normalize the observed traffic action to `accept` or `deny`. FortiGate
uses those values directly. PAN-OS uses `allow` and `deny`. Check Point
uses `Accept` and `Drop`. Preserve missing or unexpected values as such.

The default window is 60 seconds. The minimum count defaults to 11 for
REP-002 and REP-003 or 6 for REP-010. Supply one positive threshold and
repeat `--window-seconds` with distinct positive values to compare windows.
Use this mode separately from DNS, session and parser revision comparisons.

Add `--window-range` to `--count-review` to find the [inclusive range of
window lengths](count_windows.md#find-the-window-range-for-one-threshold)
for the chosen count. Read `count_review.window_range` for this single
pack. The source lines use the original plan order even when the export
is shuffled. A passing interval does not change the requested window's
verdict.

Read `parser_verdict` first. Any line or field mismatch withholds
`count_review`. On a clean parse, each entry in `count_review.windows`
gives the [peaks, ranges and source lines](count_windows.md#read-a-threshold-test)
computed from the parsed rows. The example passes with peaks of 52 and 9.
Adding a one-second window misses the positive group. Adding a 300-second
window also matches benign groups. Either addition produces exit 1 even
with a passing parser. These are synthetic checks only. No rule runs.
