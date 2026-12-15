# Check parsed fields against a synthetic plan

Use this checkout tool to find field loss, time conversion errors and
incorrect values before testing a rule. It reads files locally. Each
comparison uses the typed events in a replayed plan as the expected values.
All reports carry `detection: not_run`.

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

## Check a parser revision

Give your offline parser only the original `telemetry.cef` file. Keep the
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
matching version and components, and all events present. Packs above
10,000 events are sampled and cannot measure loss across the whole input.
Unsupported references, mismatched digests, unknown fields or line numbers,
ambiguous JSON keys and invalid exports also leave the comparison inconclusive.

Keep parser output private. The report omits raw values. Hashes help catch
file drift. They do not authenticate the pack or the export. A local pass
checks Replicant's synthetic rendering and parsing together. A supplied
export measures only the reported fields for that input. Neither mode
establishes live collector receipt or rule behavior.
