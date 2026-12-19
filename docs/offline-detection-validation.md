# Offline detection validation

Replicant can evaluate its generated telemetry before a SIEM is available. The
offline track has two tiers with deliberately narrow claims:

| Tier | Command | What it proves | What it does not prove |
|---|---|---|---|
| Tier 0, plan | `replicant validate REP-001 --tier plan` | The deterministic plan satisfies the packaged contract for event families, signal fields, measurable axes, completeness, and declared control mode. | Collector receipt, parsing outside Replicant, or a detection alert. |
| Tier 1, ingest | `replicant validate REP-001 --tier ingest` | The real UDP or TCP emitter delivered the expected run-tagged records to Replicant's loopback receiver and the selected profile's required fields parsed back. | A live SIEM accepted the source, applied a parser, or fired a rule. |

Neither tier executes an attack. Both generate and inspect log records only.
Tier 1 binds only to `127.0.0.1`; it does not create a second network-egress
path. Live collector and detection validation remain manual, lab-gated work.

For the four [reference specs](detection-specs/README.md), use a passing
tier 0 pack to [check normalized parser values](../tools/parser_check.md)
per CEF line. For plans above 10,000 rows, supply a separate
[full render](../tools/parser_check.md#check-a-sampled-plan) with
`--full-cef`. A sample alone is inconclusive. This optional check leaves
the pack and tier verdict unchanged.

## Contract registry

The catalog has 31 techniques, including 26 standalone controls. Each technique
has one entry in `replicant/data/detection-contracts.yaml` covering

- observation-window derivation;
- deterministic measurable axes;
- negative-control mode and intended discriminator.

At load time, `replicant.validation.contract.load_contracts` resolves event
families, held and varied signal fields, preset values, foil presence, and
transferability from `technique-catalog.yaml`. Loading fails if coverage is not
exactly one contract per technique, a referenced preset key is absent, a signal
field is undeclared, or standalone-control mode disagrees with `emits_foil`.
This keeps the technique catalog as the source of truth.

The negative-control modes are:

- `standalone`: positive and negative streams can be selected separately;
- `embedded`: required history is part of the positive plan;
- `calibration`: the technique is a benign calibration stream;
- `unsupported`: Replicant cannot represent a credible control with its
  synthetic firewall telemetry.

REP-011 is explicitly `unsupported`. A credible geovelocity control depends on
observed GeoIP or ASN enrichment plus approved-travel context. Documentation
range addresses and supplied country strings cannot exercise that dependency,
so Replicant does not emit a weak foil.

## Tier 0 evaluation

Tier 0 checks positive events, expected families, signal-field presence, plan
completeness, chronological order and the measured axes. It checks time bounds
for single-interval presets and session spans for REP-014. Some contracts also
describe context or historical dependencies outside these measurements.

- `control_present` checks for a required standalone benign stream.
- `control_separated` rejects positive copies and evaluates implemented
  discriminators such as cadence, grouped cardinality, login recovery and DNS
  outcomes. A different stream alone is insufficient. Unimplemented comparisons
  show `not_run` even when the measured plan checks pass.
- `negative_control` summarizes these results for older clients. A missing
  required stream fails. An unmeasured comparison receives no credit.

For automation, `--json` emits the resolved contract or the full result, including
dimension statuses, check details and evidence paths. A job requiring measured
separation should explicitly require `dimensions.control_separated == "pass"`.

```bash
replicant validate show REP-005 --json
replicant validate REP-005 --tier plan --intensity high --json
```

### History and correlation checks

The following comparisons use both streams of the generated preset. Inspect the
`control-separated` check for the observed values or the first broken join.

| Case | Positive behavior | Benign comparison |
|---|---|---|
| REP-005 | Bulk transfer after three low-volume buckets for this host | Matching current transfer after three high-volume buckets |
| REP-013 | Each generation starts from accepted destinations in the preceding generation | Stable source set on the same port |
| REP-014 | Small symmetric exchanges within distinct TCP sessions, each with stable endpoints and ports | Stable TCP flows and matching share cadence with more variable outbound bytes |
| REP-016 | Distinct failing names at the preset NXDOMAIN ratio | Up to five recurring failed names on the same source |
| REP-018 | VPN address joins successive logins and flows, with the preset identity switch | One administrator and one source |
| REP-019 | More than two destination and port combinations per source | At most two per source, with the same gap bounds |
| REP-022 | Ordered IPS stages on one endpoint pair, allowing a final direction reversal | Matched alerts in reverse stage order on another pair |
| REP-043 | Alert, accepted continuation and later egress on each victim | Broken victim join and reversed order |
| REP-046 | Fresh address on a network new to that user | Fresh address on a rarely used network already in that user's history |

REP-008, REP-017 and REP-020 embed their history in the positive stream. Their
checks cover per-host destination novelty, the resolver-to-HTTPS switch and the
pause before paired known and new FQDN queries. Standalone control dimensions
remain `not_run`. These checks establish neither encrypted content nor domain age.

## Tier 1 ingestion

The emitter sends marked CEF to a private local receiver. The receiver streams
the capture to a temporary file. The validator removes syslog framing and
matches SHA-256 fingerprints of complete received CEF payloads against the sender
with multiplicity. Reordering is reported separately. Missing, unexpected,
excess duplicate or invalid records fail delivery. A successful comparison also
requires the mapped fields for each matched event family. Unsupported mappings
remain profile limitations.

When a contract requires a mapped `externalId`, the parsed value must
equal the planned session ID. PAN-OS uses `cn1` with `cn1Label=SessionID`
on traffic, DNS and IPS. A tunnel ID or configuration sequence in that
slot cannot satisfy a session requirement. Check Point's traffic `cn1`
measures elapsed time and remains unavailable for session joins.
For a separate check of grouping by endpoints, ports, protocol and
elapsed time between observations, see [idle timeout ranges](../tools/mapping_gaps.md#test-idle-timeouts-on-check-point-flows).
The [session identifier reference](paloalto-cef-reference.md#session-identifiers)
lists the family boundaries. Review component drift and repeat earlier
PAN-OS validations and local receipt checks after this update.

File and fixture filters use inclusive event-time windows. FortiGate supplies
`FTNTFGTeventtime` in seconds, PAN-OS supplies `rt` in seconds and Check Point
supplies `rt` in milliseconds. Replicant generates whole seconds. The filters
require one native timestamp in ASCII decimal digits and reject fractional
seconds, conflicting time fields and unsupported vendor mappings. A fixture
without a vendor can supply `eventtime` as Unix seconds. JSON integers are
also accepted. Missing or invalid times are reported separately.

The local parser rejects repeated CEF keys and extension keys that overwrite
a header field. It checks before filtering by run ID so a second marker cannot
hide a malformed record. Such rows count as invalid in the private receiver
and have no sample link. Escaped equals signs inside values remain literal.
File fixtures require a JSON list of objects with unique keys. When both
`run_id` and `flexString1` are present in a fixture, they must agree.

This parser change affects component digests. Keep earlier packs for history
and regenerate reviewed baselines after checking the differences.

```bash
replicant validate REP-003 --tier ingest --transport udp
replicant validate REP-003 --tier ingest --transport tcp
```

The receiver replaces malformed UTF-8 and reports reader errors. It accepts TCP
reconnections with up to 16 concurrent readers. Delivery and detection use
separate source protocols. No live alert adapter is enabled.

`docs/rsyslog-receiver.conf` is a minimal operator reference for writing received
messages to a file. It is not used by the in-process loopback receiver and is not
evidence of a particular SIEM parser behavior.

## Verdicts and exit codes

`ValidationResult` carries a verdict plus separate plan, delivery, detection,
and negative-control dimensions. `NOT RUN` is a state, not a pass.

| Verdict | Meaning |
|---|---|
| `pass` | Every dimension executed at this tier passed. |
| `fail_no_events` | Expected telemetry was absent: no positive events, a declared event family or standalone negative control missing, or records lost or unparseable between sender and receiver. |
| `fail_contract` | The telemetry is present but a declared property of it is not met: a truncated plan, a signal field never populated, an out-of-order plan, or a measurable axis below its threshold. Added 2026-09-26; these cases were previously reported as `fail_no_events`. |
| `fail_no_alert` | Ingestion passed, a detection source was queried, and no alert was observed. Offline CLI tiers never manufacture this result. |
| `inconclusive` | No failure was observed, but the available evidence cannot decide the requested claim. |

CLI exit codes are `0` for pass, `1` for a named failure, `2` for inconclusive
without failure, and `3` for usage or configuration errors.

## Evidence directory

CLI validation writes to `<manifest-dir>/evidence/<run-id>/` by default. Use
`--evidence-dir` to select a different CLI root. Reserve
`<manifest-dir>/web-evidence/` for the web service. Each pack contains eight files.

```text
manifest.json
contract.yaml
result.json
telemetry.cef
telemetry.json
mapping.md
REPORT.md
replay.json
```

All received records are checked. The archive retains up to 10,000 rows using a
first, middle and last sample. In `telemetry.json`, `source=plan` contains logical
events. For `source=received_cef`, each event is parsed directly from its matching
line of `telemetry.cef`. The separate `links` array records zero-based observation
and plan indices, the expected control and the logical `family` of the
matched plan event, such as `event:vpn`. Older links lack the family key.
Unmatched or ambiguous payloads receive no plan index, family or control.
Ground truth stays out of the transmitted CEF. The family identifies the
generator's intended record type. Independent parser classification remains
unmeasured.

Web downloads and retention use the dedicated web directory only. The ZIP is
published last. Cleanup retains the newest completed web packs
(`--evidence-keep`, default 20), skipping symlinks and unfinished work. CLI
defaults and legacy mixed archives stay on disk outside this directory. Access
legacy ZIPs through the filesystem.

## Deterministic replay

`replay.json` records the technique, intensity, seed, duration, control
selection, anchor, parameter overrides, vendor, event count, Replicant version,
and a SHA-256 digest of canonical event records.

```bash
replicant replay manifests/evidence/RUN-.../
replicant replay manifests/evidence/RUN-.../replay.json
```

Replay regenerates the plan without opening a collector. It compares parameters,
event count and canonical event digest. Recipe 1.1 also checks each of the other
seven files against its SHA-256 digest. Run replay on the unpacked directory.
Recipe 1.1 requires the full run request, including an explicit duration
(null for the preset), overrides and effective parameters. Replay rejects
duplicate JSON keys, invalid field types and legacy versions carrying 1.1
digest maps. When the manifest hash matches, replay checks the technique,
vendor, preset, seed, controls, duration, anchor, count and version against it.
Conflicting identity or malformed input returns exit 3. Effective parameters
must agree with both the regenerated plan and the intact manifest, preserving
JSON types. A mismatch fails the plan check with exit 1.

The recipe also fingerprints the resolved technique, contract and available
engine, renderer, serializer, parser and evaluator source files, including the
relationship checks. Loopback packs also fingerprint the syslog emitter
(`syslog`), local listener (`receiver`) and payload matching code (`receipt`).
Replay checks the tier against the manifest's send statistics when both files
are intact. Duplicate keys in either file or contradictory tiers return exit 3.

When assessing a current loopback result, the [Coverage helper](../tools/coverage_snapshot.md#check-loopback-send-statistics)
also checks the port and reconciles the completed manifest's send count,
bytes and transport counters. A valid replay digest alone cannot establish
that a recorded receipt is consistent.

A changed component or a changed or missing artifact returns exit code 1
even if plan reproduction passes. This includes older 1.1 loopback packs
without the three fingerprints. Keep the originals and repeat ingestion
to establish current receipt. Plan-only packs do not depend on those files.
A source change can be cosmetic, so review the diff. Recipe 1.0 reports
artifact integrity as unknown. These hashes detect
changes relative to the stored recipe. The recipe is unsigned, so retain a trusted
copy separately. Replay makes no fresh delivery or detection claim.

## Web API and UI

The authenticated API mirrors the Orchestrator path:

- `GET /api/validation/contracts/{technique_id}`;
- `POST /api/validate`;
- `GET /api/evidence/{run_id}`.

`POST /api/validate` answers 409 while another validation or a run is active
(added 2026-09-26: twelve concurrent validations had exhausted server memory).

The technique detail buttons validate a medium preset with the configured
default seed, both streams where available and local UDP for ingestion. They
ignore edits in the run panel. Changing the technique or vendor clears the result.

The technique detail view shows the contract, logical fields and families,
selected-profile native fields, control mode, observation window, measurable
axes, transfer limitations, tier, verdict dimensions, and evidence download.
Unexecuted dimensions use a neutral dashed `NOT RUN` treatment that is visually
different from green `PASS`.

## Remaining gate

Offline evidence must not be promoted into a live-detection claim. The next gate
still requires an operator-controlled LogRhythm lab to establish source
identification, parser behavior, field mapping, delivery loss, and rule alerts.
Palo Alto and Check Point mappings remain `[Unverified]` until real appliance
evidence supports changing them.
