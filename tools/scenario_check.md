# Check scenario exports after parsing

Use this checkout tool to see which records a parser lost or changed in a
mixed synthetic scenario. Choose SCEN-001 through SCEN-005. Each uses the
catalog presets, original event times and both controls. The examples below
start with SCEN-005, the default. The tool works offline.

## Start with the local parser

Choose a fresh directory. Use `fortigate`, `paloalto` or `checkpoint`.

```sh
python -m tools.scenario_check --vendor fortigate --seed 1337 --prepare out/chain
```

The command writes `telemetry.cef` and Replicant's own parser output in
`local.json`. It prints a JSON report. At seed 1337 expect 379 matched rows
including 208 benign rows. The offline regression workflow retains this
example for each renderer.

## Check your parser

Give the parser only `telemetry.cef`. Track each input's one-based line number
through parsing. Preserve missing rows as omissions and duplicate rows as
separate entries with the same line number. Output order does not matter.
Never reconstruct a missing field or line number from the example.

Use the structure of `local.json` to export the actual result. Include a
nonblank `parser` and `parser_revision`, the SHA-256 of the original input bytes
as `telemetry_sha256`, a Boolean `complete` and an `events` array. Mark complete
only after processing the entire input and exporting all the parser output.
Each array item has an integer `line` and a `fields` object. Include only these
normalized fields and omit absent values or use null.

| Key | Type and meaning |
| --- | --- |
| `eventtime` | Integer Unix seconds. Convert Check Point milliseconds exactly. |
| `src`, `dst` | Source and destination address strings |
| `dpt` | Integer destination port |
| `duser` | User string from the authentication event |
| `tunnelip` | Assigned address string from `FTNTFGTtunnelip`, `PanOSPrivateIPv4` or `office_mode_ip` |

Keep the export private. Use the same checkout, renderer and seed.

```sh
python -m tools.scenario_check --vendor fortigate --seed 1337 --export /private/parsed.json
```

## Compare two parser revisions

For any of the five scenarios, run two revisions of the same parser on
the identical CEF bytes. Keep the same profile, scenario, seed and Python
version. Supply complete exports in baseline then candidate order.

```sh
python -m tools.scenario_check --scenario SCEN-005 --vendor fortigate --seed 1337 \
  --compare /private/before.json /private/after.json
```

Start with the candidate verdict. A candidate passes only when every
source row matches the plan, even if the baseline lost records. Both
sides report revision identifiers, export hashes and checks. Keep these
identifiers non-sensitive. Incompatible inputs, incomplete exports or
repeated revisions give exit 2 without partial results.

Use `changes` to inspect each affected line and field. The `checks` array
lists every join or control using that line. At seed 1337, restoring
`src` on line 234 while losing `tunnelip` on line 216 leaves the same
matched count. The first change recovers a share flow. The second
breaks both `vpn_to_path` and `login_path`.

- `newly_broken` sets `regression` to true. `recovered` lists fixes.
- `persistent` lists faults on both sides. Even a persistent fault alone
  gives exit 1.
- Missing or duplicated rows appear under the field `row`. A field fault
  opposite an ambiguous row is `unassessed`. Check row identity first.

## Date saved parser exports

To require current results, supply a positive `--max-days` and one
`--observed-at` per file. Use actual parser observation times in Unix
seconds. For comparisons, give the baseline time first and candidate
time second. Either observation may be older.

```sh
python -m tools.scenario_check --scenario SCEN-005 --vendor fortigate --seed 1337 \
  --export /private/parsed.json --max-days 30 --observed-at "$PARSED_TIME"

python -m tools.scenario_check --scenario SCEN-005 --vendor fortigate --seed 1337 \
  --compare /private/before.json /private/after.json --max-days 30 \
  --observed-at "$BASELINE_TIME" --observed-at "$CANDIDATE_TIME" \
  --max-skew-seconds 3600
```

The second example requires the two observations within one hour of
each other. The optional skew limit is inclusive. Zero requires the
same second. Only comparisons support a skew limit. Preparation makes
no freshness assessment. Omit all timing options for an undated check.

Read `age.inputs` for each deadline, `age.expires_first` for all ties
and `age.skew_seconds` for the interval. Each observation remains
current through its timestamp plus the allowed number of 86,400-second
days. The next second is stale. Expiry takes priority over excess skew.
Operator-supplied dates cannot be verified from synthetic event times
or file modification times.

- Read the top-level verdict before using the result. A stale or widely
  spaced pass becomes inconclusive (exit 2). A parser fault still fails
  (exit 1). Both retain `measured_verdict` and the line-level findings.
- Missing, nonpositive or future observation times under an age policy
  prevent scoring. Supply each file option, scenario, seed, vendor and
  limit only once. Use the full option names. Repeated settings or
  timing options with `--prepare` return exit 2 before writing any files.

## Find a broken link

The checker verifies that the expected path forms an ordered chain, then
compares every input line against its typed event. All six fields count
where present, including unexpected values. A parser that changes both
sides of a join to the same wrong address still fails.

| Check | Rows at seed 1337 | Evidence required |
| --- | ---: | --- |
| `vpn_to_path` | 98 | All REP-046 assignments and REP-018's opening VPN, login and flow agree on the initial host. |
| `login_path` | 9 | The VPN assignment, successive logins and flows preserve every hop in order. |
| `path_to_shares` | 68 | The last flow's destination becomes the source of every REP-052 share flow. |
| `benign` | 208 | All three stages retain the benign rows and their fields. |

Checks overlap at the handoffs. Use `matched` for the count of unique
correct lines. A check fails if any included row differs. Inspect
`problems` for the source line and affected fields or row multiplicity.
For example, if line 234 loses `src`, only `path_to_shares` fails.

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | pass | Every source line has exactly one correct normalized row. |
| 1 | fail | The completed parse lost, duplicated or changed records. |
| 2 | inconclusive | Check input identity, export completeness, format, reference plan or output directory. |

The report includes the parser identifiers and input, plan and export hashes.
It omits field values. Hashes cannot establish provenance. The local example
exercises Replicant's renderer and parser together. The VPN handoff checks an
address shared by multiple sessions. It cannot identify a particular login
or prove user continuity. These checks measure parser fidelity on synthetic
data. Receipt, alert correlation and false positives remain unmeasured.

## Check SCEN-004 staging and egress

Use the same procedure with `--scenario SCEN-004` on both commands.
Omitting the option still selects SCEN-005. The SCEN-004 fixture uses
REP-054 medium and REP-005 high with both controls. Give the parser
only the generated CEF and preserve one-based source line numbers.

```sh
python -m tools.scenario_check --scenario SCEN-004 --vendor checkpoint --seed 1337 --prepare out/staging
python -m tools.scenario_check --scenario SCEN-004 --vendor checkpoint --seed 1337 --export /private/staging.json
```

Add `out_bytes`, the integer value of CEF `out`, to the normalized fields
above when checking SCEN-004. The records also carry `eventtime`, `src`, `dst`
and `dpt`. Leave the two absent authentication fields out or use null.
The same completeness, hash, privacy and exit rules apply. The offline
workflow retains local results under `out/staging/`.

| Check | Rows at seed 1337 | What to inspect |
| --- | ---: | --- |
| `staging_to_egress` | 292 | All 52 SMB flows land at the workstation that later originates 240 outbound records. |
| `backup` | 33 | The other SMB flows land at a separate backup destination. |
| `routine_egress` | 240 | A different workstation has a history of bulk transfers. |

Both fan-ins must finish before the first egress record. Each outbound
host has three history windows of 60 records and one current window
of 60. The current times, destination, port and byte counts match
across hosts. The staging host has a lower historical total. The
checker first verifies the reference, then compares every source line
to the normalized output. It can catch an incorrect address on both
sides of the join. It does not infer asset roles, establish file
provenance or measure a correlation rule.

## Check SCEN-001 through SCEN-003

Select the same scenario, seed, renderer and Python version for preparation
and scoring. A single benign timestamp in SCEN-003 differs between Python
3.11 and 3.12 at seed 1337. Allow about 150 MiB per SCEN-002 fixture on
disk and additional memory for the full export.

```sh
python -m tools.scenario_check --scenario SCEN-003 --vendor paloalto --seed 1337 --prepare out/login
python -m tools.scenario_check --scenario SCEN-003 --vendor paloalto --seed 1337 --export /private/login.json
```

Add one field to the six listed above for each scenario. Keep it absent
or null on records where the source has no such value.

| Scenario | Rows including benign at seed 1337 | Additional field |
| --- | ---: | --- |
| SCEN-001 | 2,626 | `out_bytes` from CEF `out`, as an integer including zero |
| SCEN-002 | 194,073 | `qname` as the complete string from `FTNTFGTqname`, `PanOSDNSQuery` or `destinationDnsDomain` |
| SCEN-003 | 2,207 | `vpn_outcome` as `success` or `failure` on VPN events only |

For VPN events, map success and failure respectively from FortiGate
`FTNTFGTaction` (`tunnel-up`, `ssl-login-fail`), PAN-OS `act` (`allow`,
`deny`) or Check Point `act` (`Accept`, `Reject`). Do not infer an outcome
from an assigned address or apply this mapping to ordinary traffic.

- SCEN-001 checks one host across discovery, callbacks and transfers.
  The callback and egress destination agree. Routine transfers match
  the last 60 bulk rows but have a larger prior byte total.
- SCEN-002 checks the scan source through five recurring destinations,
  three new contacts and DNS activity. The last three contacts and all
  96,000 positive queries form `contact_to_dns`. Benign queries match
  the time, host and resolver with fewer distinct names.
- SCEN-003 links the IPS and failed VPN sources, the attempted and
  successful username, then the assigned address to the callback
  source. This does not establish how a credential was obtained.

Each check uses the original stage membership. The benign group spans
all stages with separate controls. Overlapping time ranges do not
change which group a row belongs to. Offline CI retains the nine
summaries in `joins/` and leaves the larger inputs in runner storage.

## Compare all three profiles

Choose any of the five scenarios. Prepare one fixture per renderer for the
same scenario and seed. The following example uses only local results.

```sh
for vendor in fortigate paloalto checkpoint; do
  python -m tools.scenario_check --scenario SCEN-005 --seed 1337 \
    --vendor "$vendor" --prepare "out/chain/$vendor"
done
python -m tools.scenario_compare --scenario SCEN-005 --seed 1337 \
  --export fortigate out/chain/fortigate/local.json \
  --export paloalto out/chain/paloalto/local.json \
  --export checkpoint out/chain/checkpoint/local.json
```

For a parser review, replace each local file with the complete normalized
export for that renderer's CEF. Keep actual exports and reports private.
Use the field definitions above. The tool requires exactly one export
per profile. It checks each input hash against a fresh render and confirms
the three typed plans have one digest. A different seed, swapped inputs,
duplicate JSON keys, incomplete export or inconsistent reference prevents
a comparison. Hashes alone cannot authenticate the input.

Inspect the JSON in this order.

1. `profiles` shows counts, affected checks, CEF and export digests.
   Match these to your private log of parser names and revisions. The
   comparison omits those identifiers, paths and field values.
2. `remediation` groups work by profile, field and fault. Start with
   missing and duplicate rows. Then inspect the first affected line for
   each mapping and rerun the comparison on new exports. Never repair
   observations by copying reference values into a result.
3. `findings` aligns one-based source lines and normalized fields. A
   field can be missing, unexpected, the wrong type or changed. Scope
   reports whether one, some or all profiles differ from the plan on
   that line and field. A shared failure can have different causes.
   If a profile has no unique row, its fields are unassessed and the
   cross-profile scope of those fields stays unassessed. A row fault
   alone produces one finding. `affected_lines` counts each line once.

For example, dropping the assigned address on SCEN-005 line 216 at seed
1337 affects both the VPN and login path checks. If all three exports
drop it, the comparison still fails. Check the three native VPN keys,
then any normalization common to the parsers.

Exit 0 means all three exports match the plan. Exit 1 reports observed
differences. Exit 2 leaves the comparison inconclusive. Offline CI uses
Replicant's own parser and retains `staging/comparison.json` and
`scenario/comparison.json` in the regression artifact. This cannot
establish third-party parser behavior, SIEM receipt or a rule outcome.

### Compare observation times across profiles

Two files can each be recent yet come from different review periods.
Add these options to the three-profile command above to require all
three observations within 30 days of review and within one hour of
each other. Use the actual parser observation times in Unix seconds.

```sh
python -m tools.scenario_compare --scenario SCEN-005 --seed 1337 \
  --export fortigate out/chain/fortigate/local.json \
  --export paloalto out/chain/paloalto/local.json \
  --export checkpoint out/chain/checkpoint/local.json \
  --max-days 30 --max-skew-seconds 3600 \
  --observed-at fortigate "$FG_TIME" --observed-at paloalto "$PAN_TIME" \
  --observed-at checkpoint "$CP_TIME"
```

Give each profile once in each set, in any order. Use a positive age.
The optional skew limit is inclusive. Zero requires the same second.
Omit the skew limit to enforce age alone. Without timing options the
original comparison makes no freshness assessment.

`age.inputs` reports each clock. `expires_first` lists the profiles
setting the earliest expiry. `expires_at` gives the first stale Unix
second. A stale observation takes priority over excess skew. Inspect
`skew_seconds` for the elapsed time between observations in either case.
File dates and synthetic event times cannot verify operator-supplied times.

Read the top-level verdict first. When `age.status` is `stale` or
`skew_exceeded`, a measured pass becomes inconclusive (exit 2).
`measured_verdict` retains the parser result. An observed fault still
fails (exit 1) with its remediation list. Invalid or future times,
missing clocks with an age policy and duplicate profile clocks prevent
grading. Repeat the observations together before relying on a pass.
