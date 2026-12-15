# Reference detection specs

Use these references to translate synthetic CEF into a test for a rule you
own. Start with the [REP-001 pilot](REP-001.md) or the draft index below.
The catalog's `ndr_rule` and `ndr_uc` identify a use case. A passing offline
validation leaves detection unmeasured.

## Scope

- **Rule ownership.** Each spec describes the logic in SIEM-neutral
  pseudocode. The lab owner implements and tunes the rule in their platform.
  Replicant does not generate or install rules.
- **Thresholds.** Preset values describe the generated records. Proposed
  rule windows and cutoffs require calibration in the intended environment.
- **Evidence.** Transferability describes the behavior a rule could exercise.
  [Offline validation](../offline-detection-validation.md) checks the plan
  or local receiver. Use the [lab runbook](../../tasks/lab-test-runbook.md)
  to separate raw receipt, field mapping and observed rule outcomes.

For paired REP-001 evidence, see the [offline pilot review](pilot-review.md).

## Normalize event time and protocol

The pseudocode uses `rt` for Unix event time in seconds and protocol numbers
6 and 17. Read the CEF extension produced by the selected renderer before
grouping events or calculating gaps. Use these encodings for Replicant files.

| Renderer | Event time key | Unit | TCP | UDP |
|---|---|---|---|---|
| `fortigate` | `FTNTFGTeventtime` | seconds | `6` | `17` |
| `paloalto` | `rt` | seconds | `tcp` | `udp` |
| `checkpoint` | `rt` | milliseconds | `6` | `17` |

For Check Point, divide the raw event time by 1,000. For PAN-OS, map
`tcp` and `udp` to the corresponding numbers. Use the event clock even
when the syslog header or receipt clock differs. A parser may already
normalize values. Check a known event before applying either conversion.
These encodings are tested on synthetic records. Live appliance output and
the lab parser need independent checks.

[Check normalized fields](../../tools/parser_check.md) against the original
plan for REP-001, REP-011, REP-016 or REP-020. Start with the local parser
or compare an offline export from a specific parser revision.

## Logical families and vendor-native fields

Detection specs name the vendor-neutral logical event families the engine emits.
They do not treat one vendor's category, signature, action, or extension key as a
universal identifier. A spec may designate one pilot profile, but it must label that
profile's native mapping separately from the logical family.

For a mixed-family plan, the spec must list every entry in `logical_families` and
state required fields per family. The primary `native_*` metadata describes only the
primary family. The aggregate `native_cef_fields_held` and
`native_cef_fields_varied` values are unions across the plan, so they cannot prove
that one particular family carries a field. Use
`native_cef_fields_by_logical_family` for that assertion and preserve explicit
unavailable fields rather than substituting a plausible vendor key.

The older `log_type`, `subtype`, `signature_id`, `action`, and `cef_fields_*` API
fields remain compatibility views of the catalog and its FortiGate binding. They do
not change with the selected vendor. Selected-renderer documentation uses the
additive `logical_*` and `native_*` fields instead.

## Machine-readable contracts and phasing

Each technique has a machine-readable validation contract in
`replicant/data/detection-contracts.yaml`. Those contracts define what the
offline evaluator can measure. The table below links the available rule
references.

REP-001 is the pilot. The parser-only drafts await owner review. Further
specs depend on observing the first live rule match.

| Use case | Rule | Technique | Spec |
|---|---|---|---|
| UC-001 | NDR-C2-001 | REP-001 Periodic C2 callback | [REP-001.md](REP-001.md) |
| UC-010 | NDR-ATO-010 | REP-011 VPN geovelocity anomaly | [REP-011.md](REP-011.md) (draft) |
| UC-015 | NDR-C2-015 | REP-016 DGA NXDOMAIN cluster | [REP-016.md](REP-016.md) (draft) |
| UC-019 | NDR-C2-019 | REP-020 First contact with a newly registered domain | [REP-020.md](REP-020.md) (draft) |

Rows are added as specs are authored; the table is not the full catalog.

Implementation note, 2026-10-19. At that revision the catalog and contracts
file held 31 entries. The index previously said 27. The three phase 2 specs were
machine-drafted from the catalog and measured plans. Each carries a
`Status` row and review notes for the owner.

Implementation note, 2026-12-15. The file and plan examples now use the
same preset, seed and vendor. The checks compare every emitted CEF row.
The three drafts still require owner review.
