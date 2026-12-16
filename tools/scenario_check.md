# Check SCEN-005 after parsing

Use this checkout tool to see which records a parser lost or changed in a
mixed synthetic scenario. The three stages use the catalog's medium presets,
original event times and both controls. The tool works offline.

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
above for SCEN-004 only. The records also carry `eventtime`, `src`, `dst`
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
