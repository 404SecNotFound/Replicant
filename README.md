<div align="center">

# Replicant

**Safe, synthetic firewall telemetry for detection engineering.**

Replicant fabricates realistic firewall CEF logs for FortiGate, Palo Alto PAN-OS, and Check Point, streams them over syslog to your SIEM, and lets a detection engineer pick an ATT&CK-grounded technique from a menu to exercise the matching detection. It writes log text only. It never runs commands, scans hosts, resolves domains, or moves data.

> **Offline validation is available. Live detection remains unverified.** Project notes report that LogRhythm received raw CEF on 3 August 2026 as an unidentified source. Correct parsing, event-time fidelity, a matching rule alert and a quiet benign control remain unconfirmed. See [offline detection validation](#offline-detection-validation) and the [lab runbook](tasks/lab-test-runbook.md).

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![FortiGate](https://img.shields.io/badge/FortiGate-golden--line%20checked-2ea44f.svg)](#what-the-output-looks-like)
[![PAN-OS / Check Point](https://img.shields.io/badge/PAN--OS%20%7C%20Check%20Point-beta-e67700.svg)](#what-the-output-looks-like)
[![Safety](https://img.shields.io/badge/entities-synthetic%20only-2ea44f.svg)](#safety-model)
[![Status](https://img.shields.io/badge/release-v0.10.0-2ea44f.svg)](CHANGELOG.md)

<br />

<img src="docs/images/webui-emitter.jpg" alt="Replicant's run workspace under the handling banner: a top command bar with profile, egress and UTC status, a selected periodic C2 technique, firewall profile and intensity controls, and a signal preview with real plan estimates" width="900" />

<sub>Every technique carries its detection use case, the fields it holds constant, the fields it varies, and the shape of the signal a rule has to catch.</sub>

</div>

---

## Contents

- [The problem](#the-problem)
- [What Replicant is, and is not](#what-replicant-is-and-is-not)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [What the output looks like](#what-the-output-looks-like)
- [Technique catalog](#technique-catalog)
- [Offline detection validation](#offline-detection-validation)
- [Workflows for detection engineers](#workflows-for-detection-engineers)
- [Three ways to run it](#three-ways-to-run-it)
- [Safety model](#safety-model)
- [Optional authoring tools](#optional-authoring-tools)
- [Determinism and testing](#determinism-and-testing)
- [Roadmap](#roadmap)
- [Prior art and positioning](#prior-art-and-positioning)
- [Attribution and license](#attribution-and-license)

---

## The problem

A detection is only as trustworthy as the last time you saw it fire. Detection engineers who want to validate a firewall rule usually face a choice: replay production captures (slow, sensitive, hard to shape), hand-craft a few log lines (brittle, not statistically realistic), or reach for a generic log generator (rarely accurate to a specific next-generation firewall on the wire).

Replicant takes a narrower, more useful position. It reproduces a specific firewall's CEF format field-for-field, streams it with realistic timing, and ties every generated behavior to a named detection use case, so the telemetry and the detection ship and get tested together. FortiGate is the trust anchor: its CEF is byte-checked field-for-field against eight golden lines. Those lines are `[Constructed]` from Fortinet's published field rules and confirmed CEF examples ([`docs/fortigate-cef-reference.md`](docs/fortigate-cef-reference.md)), not captured from a live appliance, and a handful of extension key names in that reference still carry `[Unverified]`. Palo Alto PAN-OS and Check Point ship as beta profiles, modeled from each vendor's public documentation but not yet confirmed against a live appliance (`[Unverified]`); clearing the markers on all three is an open community-contribution ask for anyone with the hardware.

## What Replicant is, and is not

**Replicant is:**

- A fabricator of log text. Every output is a synthetic string sent to one operator-configured collector.
- Vendor-profile driven. FortiGate (FortiOS) was modeled first, field-for-field, against a documented CEF reference; Palo Alto PAN-OS and Check Point followed. Each profile has its own reference doc with golden sample lines used as the correctness oracle.
- A validation harness that links each technique to a detection use case. Several techniques can exercise the same rule.
- Deterministic and seedable, so a run is reproducible for tests and for the analyst reviewing it.
- Open-source detection-as-code tooling for detection engineers, CLI-first. The web UI is an optional extra; anything the menu does, `replicant run ...` does headless. Apache-2.0, no vendor affiliation.

**Replicant is not:**

- An attack tool. It never executes commands, never scans real hosts, never resolves or contacts real infrastructure, and never moves real data. Attack names and byte counts are fields in a log line, nothing more.
- A packet crafter. It writes application-layer log records, not raw network traffic.

Use Replicant only in environments you own or are authorized to test.

## How it works

The presentation layer (a headless CLI, a Rich terminal menu, and a web UI) calls a single Orchestrator. The Orchestrator resolves a request into a deterministic event plan, renders each event through a vendor profile and a vendor-neutral CEF serializer, and sends it to the configured transport. Adding a new firewall vendor means implementing one profile interface plus a reference file; the Scenario Engine and CEF serializer stay vendor-neutral.

```mermaid
flowchart TD
    subgraph P["Presentation (same actions everywhere)"]
        CLI["Headless CLI<br/>replicant run ..."]
        MENU["Rich terminal menu"]
        WEB["Web UI + embedded terminal"]
    end
    ORCH["Orchestrator<br/>plan, emit, validate, evidence, manifest"]
    ENGINE["Scenario Engine<br/>deterministic, no I/O, seeded"]
    ENT["Entity Model<br/>synthetic hosts, users, ports"]
    PROFILE["FortiGate Vendor Profile<br/>field dictionary, signature IDs, severity"]
    CEF["CEF Serializer<br/>header + extension escaping (vendor-neutral)"]
    TRANS["Transport<br/>UDP / TCP / TLS syslog, file sink"]
    COLL["Operator collector<br/>(the only network egress)"]

    CLI --> ORCH
    MENU --> ORCH
    WEB --> ORCH
    ORCH --> ENGINE
    ENGINE --> ENT
    ENGINE --> PROFILE
    PROFILE --> CEF
    CEF --> TRANS
    TRANS --> COLL
```

The rule that holds the design together: no behavior lives only in one interface. Anything the menu or the web UI can do, `replicant run ...` can do headless.

## Quick start

Requires Python 3.11 or newer.

```bash
git clone https://github.com/404SecNotFound/Replicant.git
cd Replicant
python3.12 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
```

### pip, CLI-first

The CLI is the product; the web UI is an optional extra. A CLI-only install pulls no Node toolchain and no web server:

```bash
pip install replicant            # CLI only
pip install "replicant[web]"     # add the FastAPI web UI
```

The `replicant` console command is the entry point for everything (`replicant list`, `replicant run ...`). `pip install replicant` requires the package to be published to PyPI; until then install the wheel attached to a [GitHub release](https://github.com/404SecNotFound/Replicant/releases) the same way (`pip install ./replicant-*.whl`).

### Container

A CLI-first image runs a technique with nothing installed on the host but a container runtime:

```bash
docker build -t replicant .
docker run --rm replicant list
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/out:/work" replicant \
  run REP-001 --intensity low --to-file /work/rep001.log --no-send
```

The image installs the CLI only; `replicant web` needs the `[web]` extra and is not in this image. Runs write to the working directory, so mount a volume at `/work` to keep the manifest and any `--to-file` output, and pass `--user "$(id -u):$(id -g)"` so the non-root image can write to your host-owned mount. The build context excludes everything but the package (see `.dockerignore`).

### Linux one-shot install

On a fresh Linux box, `scripts/install.sh` does the whole setup and then verifies it:

```bash
git clone https://github.com/404SecNotFound/Replicant.git
cd Replicant
./scripts/install.sh
```

It checks prerequisites first and, if any are missing, prints exactly what it will install and asks before touching the system. It then creates `.venv`, installs Replicant, builds the web UI, and proves the install works by loading the catalog, rendering CEF to a file, and sending a run over loopback UDP.

Flags: `--no-web` (CLI only), `--dev` (dev extra), `--yes` (non-interactive), `--dry-run` (show every action, change nothing).

The installer resolves prerequisites by asking your package manager what it would actually install, **before** it asks for sudo. If nothing on offer can reach Python 3.11, it refuses and tells you what to do rather than installing packages that would not help.

| Distribution | Status |
|---|---|
| Debian 13, Fedora | Check the available Node version before building the web UI. |
| Debian 12, Ubuntu 24.04 | The supplied Node 18 is too old. Use `--no-web` or install a supported Node release. |
| RHEL / Rocky / Alma 9 | Use Python 3.12 and a supported Node release, or `--no-web` for CLI only. |
| Ubuntu 22.04, Debian 11, RHEL / Rocky / Alma 8 | Refused, with guidance. These ship Python 3.10 or older, and Ubuntu 22.04 offers `python3.11` only as a release candidate. Add the deadsnakes PPA (Ubuntu) or a versioned package, then re-run. Verified on Ubuntu 22.04. |

The web toolchain requires npm and Node 20.19+ within 20.x or Node 22.12.0 and later. Node 21 is unsupported.

Verified means the installer was executed against that distribution's live package repositories. [Unverified] on Alma, on RHEL proper as distinct from Rocky, and on Arch and openSUSE, whose package mappings are carried over unchanged and unexercised. The interactive consent prompt and the `sudo` elevation path are also [Unverified], since the container runs that validated the rest execute as root.

Installing pulls packages from your distribution, PyPI, and npm. That is install-time egress and is separate from the runtime rule that Replicant's only network egress is the collector you configure.

Start offline. These commands need no collector and use reproducible event times.

```bash
replicant list
replicant run REP-001 --intensity medium --duration 15m --seed 1337 --to-file ./rep001.log --no-send
replicant validate REP-001 --tier plan --seed 1337 --json
```

Validation evaluates the full preset with both streams where available. It does not read the preceding output file. For the paired 15-minute rule test, follow the [pilot procedure](docs/detection-specs/REP-001.md). Keep the same syslog format and time zone across both runs. Finish observing the positive run before starting the benign run. Retain both [final collector manifests](docs/detection-specs/pilot-review.md#check-final-manifests) and obtain a separate current approval file before reporting pilot coverage.

For an authorized lab, substitute the collector address and port. Save the destination with `--save` and select it explicitly with `--profile`.

```bash
replicant connect --host 10.20.0.50 --port 514 --transport udp --save lab-udp --test
replicant run REP-001 --profile lab-udp --vendor fortigate --mark-synthetic --intensity medium --duration 15m --seed 1337 --anchor now --pace plan --controls positive
```

`connect --test` sends one benign line and prints what that did and did not establish, the same report the web UI's Collector tab shows from *Send test log*: a verdict, the source -> destination path with its interface and next hop, what the result proves and what it does not. It exits 1 when the collector refused or could not be reached. A UDP verdict is never stronger than `sent_unconfirmed`, because UDP has no acknowledgement; confirm receipt on the collector. Every live run prints the same path line on stderr before it sends, so a mistyped collector octet that routes via a gateway is visible before the first datagram.

A TLS profile keeps the private CA setting for the run. Use a persistent absolute CA path and a certificate valid for the collector address.

```bash
replicant connect --host 10.20.0.50 --port 6514 --transport tls --tls-cafile /path/to/ca.pem --save lab-tls --test
replicant run REP-007 --profile lab-tls --intensity high --duration 8m --anchor now
```

A TCP or TLS collector that drops the connection mid-run is reconnected up to three times (after 0.5s, 1s, 2s) and the record whose send failed is sent again; the manifest's `send_stats.reconnects` and `send_stats.resent` count this. TCP has no application acknowledgement, so records already buffered in the kernel when the collector closed can still be lost without an error. Only the collector's own count confirms delivery.

`replicant run`, `replicant scenario run` and the menu treat SIGTERM (what `systemctl stop` and `docker stop` send) like the kill switch: the manifest is finalized as `stopped` and the process exits with status 143.

Emit the same technique as another vendor's CEF instead of FortiGate. `--vendor` also works on `connect`, and the vendor is selectable in the Rich menu (`[v]`) and the web UI:

```bash
replicant run REP-009 --intensity high --vendor paloalto   --to-file ./out/panos.log      --no-send
replicant run REP-009 --intensity high --vendor checkpoint --to-file ./out/checkpoint.log --no-send
replicant run REP-009 --intensity high --signature-mode single --to-file ./out/targeted-ips.log --no-send
replicant run REP-030 --intensity medium --to-file ./out/distributed-spray.log --no-send
```

Palo Alto renders to PAN-OS CEF ([`docs/paloalto-cef-reference.md`](docs/paloalto-cef-reference.md)) and Check Point to Log Exporter CEF ([`docs/checkpoint-cef-reference.md`](docs/checkpoint-cef-reference.md)). Both reference docs are `[Unverified]` against a live build and each carries eight golden sample lines that reuse the same synthetic entities as the FortiGate oracle for direct comparison.

For session joins, check the [PAN-OS custom slot label](docs/paloalto-cef-reference.md#session-identifiers).
The same numeric slot can carry a network session ID, a tunnel ID or a
configuration sequence. Check Point uses it for elapsed time on traffic.

Compose several techniques into one ordered, multi-stage attack chain that shares a synthetic through-line (one victim host, one adversary IP), then preview its coverage or emit the merged CEF timeline:

```bash
replicant scenario list
replicant scenario show SCEN-001
replicant scenario show SCEN-005 --controls both --seed 1337 --json
replicant scenario run SCEN-001 --seed 1337 --to-file ./out/s1.log --no-send

# ask the whole chain to fit a window, then deliver it over that window
replicant scenario run SCEN-003 --duration 2h --anchor now --pace plan --host 10.20.0.50

# compose each stage's benign foil onto the same timeline (default is the attack alone)
replicant scenario run SCEN-003 --controls both --to-file ./out/s3.log --no-send

# staging fan-in onto one workstation, then bulk exfil from that same host overnight
replicant scenario run SCEN-004 --seed 1337 --to-file ./out/s4.log --no-send

# unfamiliar VPN source, a login chain across workstations, then an SMB write fan-out
# from the host the chain ended on
replicant scenario run SCEN-005 --seed 1337 --to-file ./out/s5.log --no-send
```

On normal completion or a handled stop, every scenario run writes an advisory
coverage document beside its manifest: it maps the chain to ATT&CK tactics, names
the cross-stage correlation key, and flags uncovered tactics. An emission error
retains its finalized error manifest without an advisory. The advisory is context
only; you author the detection design.

[Check SCEN-004 after parsing](tools/scenario_check.md#check-scen-004-staging-and-egress)
to verify that the staging destination becomes the egress source. The
checker also verifies the backup and routine transfer controls.

From a checkout, [check SCEN-005 after parsing](tools/scenario_check.md)
to locate field loss across the VPN assignment, login path and file-share
flows. The offline fixture mixes both streams and leaves alerts unmeasured.

[Check SCEN-001 through SCEN-003](tools/scenario_check.md#check-scen-001-through-scen-003)
to locate changes to outbound byte counts, DNS names or VPN outcomes
across the stages of each chain.

[Compare two parser revisions](tools/scenario_check.md#compare-two-parser-revisions)
to see which scenario links broke or recovered, even when both revisions
match the same number of records.
[Date saved parser exports](tools/scenario_check.md#date-saved-parser-exports)
to catch expired observations and revisions tested too far apart.

[Compare all three parser exports](tools/scenario_check.md#compare-all-three-profiles)
and [check their observation times](tools/scenario_check.md#compare-observation-times-across-profiles)
on any one of the five scenario plans to isolate shared and profile-specific
faults. The report prioritizes missing and repeated records before field fixes.
For SCEN-004 and SCEN-005, [compare the same rule across all profiles](tools/scenario_alerts.md#compare-the-same-rule-across-profiles)
to find missing chains, extra alerts and late detections on each parsed input.
[Trace benign lines across profiles](tools/scenario_alerts.md#trace-benign-lines-across-profiles)
to see which false alerts cite the same underlying records.
[Date all nine exports](tools/scenario_alerts.md#date-all-nine-exports) to
catch old evidence or observations collected too far apart.

For paired comparisons, regenerate older SCEN-001, SCEN-002 and SCEN-004
fixtures. Pinning used to suppress the benign REP-002 or REP-005 stream
even when another stage supplied benign rows.

A scenario run is the attack chain alone by default, which is what every scenario
run emitted before 2026-10-07. `--controls both` composes the benign foil of each
foil-emitting stage onto the same timeline, so a correlation rule is scored against
look-alike traffic as well as the chain, and `--controls negative` emits the foils
alone. The stage event count and covered tactics refer to planned positive
records. Benign-only runs report no covered tactics.

Use [scenario preview](docs/run-manifest.md#preview-scenario-controls) before
a paired test. It reports each stage's planned control counts and exits 1
for missing streams or truncation. Add `--json` to compare the stage list
and plan hash in CI. A preview writes no manifest and sends no events.

From a checkout, [open the stage dashboard](tools/stage_coverage.md) to
compare all scenarios. Filter by missing controls, parser-only stages or
profile mapping gaps and expand a stage for next checks.

## What the output looks like

Each vendor profile renders the same technique into its own CEF dialect. Taking FortiGate as the example: vendor `Fortinet`, product `Fortigate` (lower-case g, matching real FortiOS output), signature ID taken from the last five digits of the FortiOS `logid`, severity as the reversed FortiOS level, and native fields with no standard CEF key carried under an `FTNTFGT` prefix. A traffic accept record looks like this (the syslog prefix is added by the transport layer and is not part of the CEF payload):

```
CEF:0|Fortinet|Fortigate|v7.4.3|00013|traffic:forward accept|3|deviceExternalId=FGVMSYNTH0000001 FTNTFGTlogid=0000000013 cat=traffic:forward FTNTFGTsubtype=forward FTNTFGTlevel=notice FTNTFGTvd=root FTNTFGTeventtime=1752661924 src=10.20.30.40 spt=51544 deviceInboundInterface=port2 dst=203.0.113.25 dpt=443 deviceOutboundInterface=port1 proto=6 act=accept FTNTFGTpolicyid=7 FTNTFGTservice=HTTPS app=HTTPS FTNTFGTtrandisp=snat externalId=48213 FTNTFGTduration=122 out=8421 in=61325 FTNTFGTsentpkt=64 FTNTFGTrcvdpkt=58
```

The field order, escaping rules, and signature IDs are pinned to the eight constructed sample lines in [`docs/fortigate-cef-reference.md`](docs/fortigate-cef-reference.md). Those lines are the correctness oracle: a test reproduces each of them byte-for-byte from the profile and serializer.

## Technique catalog

The catalog is the single source of truth for the menu, the CLI, and the engine. Each entry names the detection use case it exercises and its MITRE ATT&CK techniques. Signature IDs marked unverified must be confirmed on a live FortiOS build before customer use.

Detection metadata has two deliberate layers. The catalog's existing `log_type`,
`subtype`, `signature_id`, `action`, and `cef_fields_*` API fields remain the
primary logical/FortiGate compatibility contract. Selecting a vendor adds
`native_*` identifiers and translated native field names from that profile.
`logical_families` names every family emitted by a mixed plan, and
`native_cef_fields_by_logical_family` is the exact per-family source of truth;
the aggregate native field lists are unions and must not be used to assume a
field exists in every family. REP-017 and REP-018 are the current mixed-family
examples. PAN-OS and Check Point mappings retain their `[Unverified]` live-appliance
status.

| ID | Technique | FortiGate log | Use case | ATT&CK | Status |
|----|-----------|---------------|----------|--------|--------|
| REP-001 | Periodic C2 callback (low-and-slow) | traffic:forward accept | UC-001 | T1071, T1571 | Implemented |
| REP-002 | Vertical port scan | traffic:forward deny | UC-002a | T1046 | Implemented |
| REP-003 | Horizontal sweep | traffic:forward deny | UC-002b | T1046, T1018 | Implemented |
| REP-004 | DNS tunneling / DNS exfil | dns:dns-query | UC-003 | T1071.004, T1048.003 | Implemented |
| REP-005 | Outbound exfil volume anomaly | traffic:forward | UC-004 | T1041, T1048 | Implemented |
| REP-006 | Destination fan-out burst | traffic:forward | UC-005 | T1018, T1046 | Implemented |
| REP-007 | Brute force and password spray | event:vpn | UC-006 | T1110, T1110.001, T1110.003 | Implemented |
| REP-008 | Newly observed external destination | traffic:forward | UC-007 | T1071, T1583 | Implemented |
| REP-009 | IDS/IPS event-rate spike | utm:ips | UC-008 | T1595, T1190 | Implemented |
| REP-010 | Denied outbound connection burst | traffic:forward | UC-009 | T1071, T1090 | Implemented |
| REP-011 | VPN geovelocity anomaly | event:vpn | UC-010 | T1078, T1133 | Implemented |
| REP-012 | Jittered and fleet-aggregate C2 callback | traffic:forward accept | UC-011 | T1071 | Implemented |
| REP-013 | Self-propagating malware spread | traffic:forward | UC-012 | T1210, T1021.002, T1021.001, T1046 | Implemented |
| REP-014 | Cryptomining pool session | traffic:forward accept | UC-013 | T1496 | Implemented |
| REP-015 | Low-throughput DNS exfiltration | dns:dns-query | UC-014 | T1048.003, T1071.004 | Implemented |
| REP-016 | DGA NXDOMAIN cluster | dns:dns-response | UC-015 | T1568.002, T1071.004 | Implemented |
| REP-017 | Encrypted DNS (DoH) policy bypass | traffic:forward + dns:dns-query | UC-016 | T1572, T1071.004 | Implemented |
| REP-018 | Lateral movement login chain | event:vpn + event:system + traffic:forward | UC-017 | T1021, T1078, T1550 | Implemented |
| REP-019 | Stealth scan below rate threshold | traffic:forward deny | UC-018 | T1046 | Implemented |
| REP-020 | First contact with a newly registered domain | dns:dns-query | UC-019 | T1583.001, T1071 | Implemented |
| REP-021 | Inbound perimeter scan reception | traffic:forward deny (inbound) | UC-020 | T1595.001, T1595.002 | Implemented |
| REP-022 | Multi-stage IDS alert chain | utm:ips | UC-021 | T1595, T1190, T1071, T1041 | Implemented |
| REP-023 | TLS 1.3 C2 with flow-only signal | traffic:forward accept | UC-022 | T1071.001, T1573.002 | Implemented |
| REP-024 | Internal host as proxy relay node | traffic:forward | UC-023 | T1090, T1090.001 | Implemented |
| REP-030 | Distributed low-and-slow password spray | event:vpn | UC-024 | T1110.003 | Implemented |
| REP-043 | Inbound alert to egress callback dialog correlation | utm:ips + traffic:forward | UC-025 | T1190, T1071 | Implemented |
| REP-028 | Firewall admin login from an unexpected source and config-change burst | event:system | UC-026 | T1562.004, T1078 | Implemented |
| REP-052 | Ransomware-like SMB write fan-out | traffic:forward accept | UC-027 | T1486 | Implemented |
| REP-053 | Internal reflector abused for amplification | traffic:forward accept (inbound) | UC-028 | T1498.002 | Implemented |
| REP-054 | Internal data staging fan-in | traffic:forward accept | UC-029 | T1074.002 | Implemented |
| REP-046 | VPN login from an unfamiliar source network | event:vpn | UC-030 | T1078, T1133 | Implemented |

REP-012 through REP-024 are each anchored to a peer-reviewed detection paper with
measured results, so the generated pattern reflects what a published detector
actually keys on rather than a plausible guess. The anchors, the evidence, and the
ideas that were considered and rejected are recorded in
[docs/technique-catalog-expansion-research.md](docs/technique-catalog-expansion-research.md)
and [round 2](docs/technique-catalog-expansion-research-round2.md).

The [2026-09-08 research follow-up](docs/technique-catalog-expansion-research-round5.md)
reviews eight additional papers. Its implemented slice adds harder benign
comparisons, phase-aware DNS sequences, beacon observation-window checks,
REP-030's distributed spray and REP-043's cross-log dialog correlation. The
[all-round review](docs/catalog-research-review-2026-09-08.md) records the corrected
source claims, telemetry boundaries and deferred candidates.

Several catalog entries test related patterns under different conditions.
REP-001 models periodic callbacks with jitter. REP-012 spreads a rarer
signal across a fleet. REP-004 and REP-015 use different DNS volumes.
REP-002 and REP-003 test counts per group, while REP-019 spreads activity
over a longer period. The outcome depends on grouping, window and threshold.

[Check count thresholds](tools/count_windows.md) on paired REP-002,
REP-003 and REP-010 records. At low intensity and seed 1337, REP-003
has 256 distinct destinations over the full plan. The busiest minute
for its positive group contains only 52.
[Compare windows and presets](tools/count_windows.md#compare-windows-and-presets)
to check the same threshold against every selected plan.
[Find the window range](tools/count_windows.md#find-the-window-range-for-one-threshold)
that catches all sampled positive groups while keeping benign groups quiet.
For a saved run,
[test the parser export](tools/parser_check.md#check-count-thresholds)
to see whether the fields survived and which line first crossed the threshold.

Where a detection depends on separating the signal from a look-alike, the plan
emits the look-alike too. A positive-only run cannot measure false alerts. REP-014 ships benign long
sessions on the miner's port and cadence with bursty bytes, REP-018 an admin star
pattern against its chain, REP-022 alert noise at the chain's own severities plus
the chain's alerts replayed out of order on another pair, REP-024 a sanctioned proxy with an
identical traffic shape, REP-030 self-correcting distributed failures, and
REP-043 broken-join and reversed-order dialogs.

REP-002, REP-003, REP-005, and REP-010 now also carry matched controls for the
per-pair scan cardinality, per-source sweep cardinality, per-host volume history,
and per-source deny burst axes. REP-011 deliberately does not: a credible VPN
geovelocity control requires observed GeoIP or ASN enrichment and approved-travel
context that synthetic address ranges cannot supply.

Use `replicant validate show REP-001 --json` with the technique ID you want
to inspect. It resolves the current contract and lists its limitations. The
[September review](docs/catalog-review-2026-09-08.md) records earlier findings.
A catalog objective describes a hypothesis that still needs a rule test.

Each technique produces a statistically shaped stream rather than flat constants. REP-001 holds the source, destination, port, and protocol constant while varying byte sizes and session identifiers on a fixed interval with jitter. REP-003 holds one source and one port while sweeping many unique destination hosts, mostly denied. REP-004 emits high-entropy query names under one synthetic parent domain with query types weighted toward TXT and NULL.

[Test the DNS draft conditions](tools/parser_check.md#review-dns-conditions)
on parsed REP-016 and REP-020 records. Compare a mixed NXDOMAIN window
with the isolated streams or measure false first contacts after reducing
the history available to the test.

[Assess rule portability](tools/portability.md) to find grouping keys that
split or collapse and action filters that lose distinctions across profiles.
[Check an alternative](tools/portability.md#recover-a-management-action)
for Check Point management operations. The [PAN-OS IPS mapping](docs/paloalto-cef-reference.md#ips-actions)
distinguishes resets and blocks in REP-022. Check Point combines them.

[Prioritize ATT&CK evidence gaps](tools/attack_gaps.md) by tactic or technique,
vendor and preset. The report separates local failures, stale measurements
and untested entries. [Export a regression suite](tools/attack_gaps.md#export-the-next-checks)
for missing plans or local TCP or UDP receipts. Limit the suite to selected IDs.
[Export expiring checks](tools/attack_gaps.md#renew-passing-checks-by-attack-mapping)
separately to keep a selected tactic current.
[Require current local evidence](tools/attack_gaps.md#require-current-evidence-for-selected-mappings)
for every exact focus match with `--require-current-focus`. The check
returns a separate exit status for gaps and inconclusive evidence.
[Require time before expiry](tools/attack_gaps.md#require-time-before-expiry)
to identify evidence due for renewal during a planned review.
A newer stale result blocks an older pass. Inspect its reasons in the
[refresh plan](tools/coverage_snapshot.md#plan-a-targeted-refresh).
[Set a warning period](tools/coverage_snapshot.md#plan-ahead-of-expiry)
to see which passing checks to repeat before they expire.
[Export a refresh suite](tools/coverage_snapshot.md#export-a-refresh-suite)
to repeat stale or expiring checks with their original local transport.

## Offline detection validation

Every technique has a packaged validation contract. Tier 0 checks the
deterministic plan without I/O. Tier 1 sends the same plan through the real UDP
or TCP emitter to a loopback receiver, reads the records back, and checks exact
run-tagged payloads, including repeated records, plus required fields for each
event family. Check `control_present` and `control_separated` separately. A
`not_run` comparison means the intended distinction remains unmeasured.

```bash
replicant validate show REP-001
replicant validate REP-001 --tier plan
replicant validate REP-001 --tier ingest --transport udp
replicant replay manifests/evidence/RUN-.../
```

These checks establish plan properties and local receipt only. Each validation
writes an eight-file evidence directory and ZIP. Above 10,000 records, telemetry
is sampled after checking the full stream. Replay compares the regenerated plan
and checks the seven files listed in the recipe separately. CLI packs default to
`manifests/evidence`. Web packs live in `manifests/web-evidence`, with the latest
20 completed web packs retained by default. Existing mixed archives remain on disk.

[Coverage](tools/coverage_snapshot.md#check-loopback-send-statistics) checks
the loopback destination and send counters before crediting a receipt.
Coverage and parser review also [recheck both control streams](tools/coverage_snapshot.md#verify-plan-measurements)
and the recorded plan decisions against the full replay.
If the totals contradict the manifest, preserve the pack and repeat validation.
[Check parser evidence age](tools/parser_check.md#check-plan-and-export-freshness)
to withhold a pass when the plan or a saved parser observation expires.

The [CEF schema check](tools/schema_drift.md) compares every low-preset
record with reviewed layouts and identifies changed fields by family and action.

The [signal gate](tools/signal_gate.md) compares parsed values with the
plan even when the CEF types stay the same. It flags lost mappings and
obsolete exceptions across all three profiles.
[Pin the reviewed input](tools/regression.md#pin-the-reviewed-input) for
schema, signal and scenario checks to catch an unexpected file change.

[Check a common idle timeout](tools/mapping_gaps.md#check-a-common-timeout-across-samples)
across Check Point plans. If the bounds conflict, inspect the original
line pairs and seeds that require different grouping decisions.

See the [offline validation contract and evidence reference](docs/offline-detection-validation.md).

<img src="docs/images/webui-validation.jpg" alt="A technique validation contract with expected event family and fields, Tier 0 and Tier 1 actions, a Tier 0 pass, and delivery and detection dimensions clearly marked NOT RUN" width="900" />

## Workflows for detection engineers

[Prepare a rule compatibility report](tools/rule_report.md) in Markdown or
JSON. Compare required grouping keys and action filters across profiles,
with the first failing line and a next step for each field.
[Review multiple seeds](tools/rule_report.md#check-several-seeds-together)
to check that a key distinguishes enough values and flag plans that
never exercised a required action.
[Check a combined key](tools/rule_report.md#check-whether-controls-share-a-group)
to find the first positive and benign records grouped together.

[Review DNS thresholds](tools/parser_check.md#review-dns-conditions)
to find the range of NXDOMAIN shares that separates REP-016 controls
and the shortest history that avoids false REP-020 contacts.
[Test one DNS setting across samples](tools/dns_samples.md) to find
which seed and preset limit the shared threshold.

[Check IPS stage order](tools/ips_sequence.md) on the parsed REP-022 stream.
Measure the shortest complete sequence on one pair and test a time window
against the reversed control and noise.
[Compare seeds and presets](tools/ips_sequence.md#compare-seeds-and-presets)
to find which sequences need the longest window and see their source lines.
[Limit the gap between stages](tools/ips_sequence.md#limit-time-between-stages)
to check whether one sequence meets both timing requirements.

For a review meeting, [create a printable validation brief and analyst report](tools/validation_report.md).
The reports separate current runs, stale evidence, synthetic rule results and paired lab observations.
[Review the latest requests](tools/validation_report.md#identify-recoveries-and-outstanding-failures)
to see which checks passed after a failure and which still need attention.
Both pages give [evidence deadlines](tools/validation_report.md#plan-the-next-review).
Use `--warn-days` to flag measurements due before your next review.
[Schedule local renewals](tools/validation_report.md#schedule-local-renewals)
from the latest passing requests. The analyst report lists due runs in deadline order.
With `--rules`, add `--rules-observed-at BASELINE CANDIDATE` to see
which synthetic export expires first. Supply both times in Unix seconds.
[Show candidate limits](tools/validation_report.md#show-candidate-limits)
for missed detections, false alerts, first-alert delay and repeats.
Both pages distinguish an existing problem from a new regression.
[Compare false alerts by role](tools/validation_report.md#compare-false-alerts-by-role)
to see which groups exceed their limits even when the overall count passes.

The following helpers run from a source checkout with Replicant installed.
Use a new output directory for each run. Keep lab data outside the repository.
[Review several evidence directories](tools/coverage_snapshot.md#review-several-evidence-directories)
with `--also-from` to include earlier runs without copying packs.

| Question | Start here | Result |
|---|---|---|
| Can each profile supply my rule's required fields? | [Review logical fields across profiles](tools/field_review.md) | Native names, required and optional gaps by family or [specific action](tools/field_review.md#require-fields-for-specific-actions) |
| Which fields broke or recovered between parser revisions? | [Compare parser output to the plan](tools/parser_check.md) | Use `--compare` for line-by-line changes and `--full-cef` for rows beyond the archive sample |
| Do the rendered values match the plan on all profiles? | [Check catalog signal values](tools/value_review.md) | Missing, invalid and changed values by family, plus unmapped signals |
| Did a parser split or merge sessions? | [Check session membership](tools/parser_check.md#check-session-membership) | First conflicting line pairs, missing IDs and [changes across parser revisions](tools/parser_check.md#compare-session-membership-across-revisions) |
| Which unmapped signals should we review first? | [Rank mapping gaps](tools/mapping_gaps.md) | Measurement dependencies, affected techniques and [Check Point idle timeout ranges](tools/mapping_gaps.md#test-idle-timeouts-on-check-point-flows) |
| Did a plan, field or local receipt check regress? | [Run a regression suite](tools/regression.md) | Case differences, JSON, JUnit and evidence packs |
| Did the first complete scenario alert get slower? | [Limit slowdowns against the baseline](tools/scenario_alerts.md#limit-slowdowns-against-the-baseline) | Seconds added on each profile and missing timing comparisons |
| Can a recent rule comparison rely on older parser output? | [Check scenario evidence age](tools/scenario_alerts.md#check-the-age-of-all-three-exports) | Separate deadlines for the parsed records and each rule evaluation |
| Did a scenario alert cite the full chain or benign records? | [Compare two rule revisions](tools/scenario_alerts.md) | Missed chains, false alerts by stage, [benign source lines](tools/scenario_alerts.md#trace-benign-records-across-revisions), [records cited together](tools/scenario_alerts.md#check-which-records-were-cited-together), repeats and [alert delay](tools/scenario_alerts.md#check-alert-delay) |
| Can I trust a quiet REP-001 benchmark result? | [Check parsed telemetry](tools/specificity.md#find-gaps-in-parsed-telemetry) | Missing rows, duplicates, changed fields and [delayed or lost eligibility](tools/specificity.md#check-when-the-eighth-callback-is-available) |
| Does a candidate rule also alert on scheduled services? | [Score the synthetic benchmark](tools/specificity.md) | Misses, repeats, latency and [false alert limits by benign role](tools/specificity.md#limit-alerts-by-benign-role) |
| Which evidence still applies to this checkout? | [Build a Coverage snapshot](tools/coverage_snapshot.md) | Per-vendor history, field gaps, scenario joins and a [targeted refresh plan](tools/coverage_snapshot.md#plan-a-targeted-refresh) |
| Where do vendor profiles disagree? | [Compare all three scorecards](tools/scorecard.md#compare-all-vendor-profiles) | Latest status per technique and vendor, earliest expiry and one optional follow-up suite |
| Which checks expire first? | [Build an evidence scorecard](tools/scorecard.md) | Plan and loopback deadlines, optional advance warnings and a separate private pilot result |
| Which REP-001 pilot issue should I fix first? | [Prioritize repairs](docs/detection-specs/pilot-review.md#prioritize-repairs) | Ordered recommendations and verification steps without run or lab identifiers |
| What does a completed lab test establish? | [Review private REP-001 exports](docs/detection-specs/pilot-review.md) | Receipt, parsing, rule outcome and delay for a specific pair |

For an [offline REP-001 release review](tools/release_readiness.md), combine
the plan, parser revisions and synthetic rule exports. The report lists
failures and untested requirements separately. It identifies newly broken
parser fields even when totals are unchanged and shows when a passing
review expires. [Date each export separately](tools/release_readiness.md#date-each-export-separately)
to see which input needs a retest.
[Check the planned release time](tools/release_readiness.md#check-evidence-through-a-planned-release)
to catch evidence that will expire before the change.
[Limit the time between observations](tools/release_readiness.md#limit-the-time-between-observations)
to keep all four exports within one review window.
[Set delay and repeat limits](tools/release_readiness.md#limit-candidate-delay-and-repeats)
to block late or repeated alerts even if the baseline has the same fault.
[Limit increases against the baseline](tools/release_readiness.md#limit-increases-against-the-baseline)
to catch a slowdown or extra repeat on any shared detection.
[Limit false alerts by role](tools/release_readiness.md#limit-false-alerts-by-role)
to catch persistent noise within an otherwise acceptable total.
Live detection stays unmeasured.

[Limit delay and repeats per detection](tools/specificity.md#limit-delay-and-repeats-on-each-detection)
to catch synthetic alerts that stay late across revisions. Use
`--max-missed-positives 0` alongside these limits to require every positive.

For a private REP-001 pair, [set pilot acceptance limits](docs/detection-specs/pilot-review.md#set-pilot-acceptance-limits)
on evidence age, first alert delay and repeat alerts. The review retains
the measured result alongside the decision under those limits.
[Check the planned sign-off time](docs/detection-specs/pilot-review.md#check-the-planned-sign-off-time)
to identify a pair that will expire before approval.

[Try two review queues](tools/specificity.md#prioritize-alerts-with-earlier-observations)
to check how earlier traffic changes alert priority. The trial retains
every alert, including scheduled services that still need review.
[Challenge the primary queue](tools/specificity.md#test-ongoing-positives)
with ongoing positives that share the same history as services.
[Compare the same rule on both histories](tools/specificity.md#compare-the-same-rule-on-both-histories)
to identify which detections disappear, slow down or start repeating.
[Check the age of both histories](tools/specificity.md#date-both-history-exports)
to catch an old export or a long gap between observations.

For a first comparison without lab exports, run the synthetic exercise.
Open `out/cadence/EXERCISE.md` to see which positives were missed, where
benign alerts increased and why a missing row is inconclusive. The second
command checks plan generation and local TCP receipt. Use independent
exports to assess your own rule.

```bash
python -m tools.specificity out/cadence --seed 1337 --exercise
python -m tools.regression --suite tools/regression.yaml --out out/smoke
```

[Rerun selected cases](tools/regression.md#rerun-selected-cases)
with `--case cadence --case login-path` and a new output directory.
The runner keeps the original field and event expectations.

[Check a rule change across separate samples](tools/specificity.md#compare-revisions-across-separate-samples)
to require fewer false alerts on every fixture while retaining positives,
first-alert timing and repeat counts.
[Limit noise by role on each sample](tools/specificity.md#limit-each-role-on-every-sample)
to keep a quiet run from masking alerts on workstations or services elsewhere.
[Check the age of every sample](tools/specificity.md#check-the-age-of-every-sample)
to find the first expiring baseline or candidate export.
[Limit the time across samples](tools/specificity.md#limit-the-time-across-all-samples)
to catch fresh pairs collected too far apart for a combined pass.

[Track synthetic rule quality over time](tools/specificity.md#track-changes-across-revisions)
to compare each revision with its predecessor and the first observation.
[Set an age limit](tools/specificity.md#check-the-age-of-the-latest-observation)
to flag an overdue retest while keeping the historical results.
[Find expired periods](tools/specificity.md#find-gaps-between-observations)
between observations and optionally limit the longest gap even after a fresh test.
[Check recurring gaps](tools/specificity.md#limit-recurring-gaps) to catch
frequent late retests or excessive time without current evidence.
[Apply absolute limits](tools/specificity.md#check-limits-across-revisions)
to catch persistent misses and noise even when the totals stay flat.
[Track false alerts by role](tools/specificity.md#track-false-alerts-by-role-across-revisions)
to see which roles still exceed their limits after a tuning change.
[Check delay and repeats across revisions](tools/specificity.md#check-delay-and-repeats-across-revisions)
to see how many detections exceeded a limit and when consecutive failures began.
[Limit increases against both baselines](tools/specificity.md#limit-increases-against-both-baselines)
to catch gradual slowdowns or extra repeats on the same detected cases.
When moving from an older [REP-001 benchmark](tools/specificity.md#what-the-fixture-measures),
regenerate both exports if the fixture digest changed at the 45-minute boundary.

[Track plan and receipt regressions](tools/scorecard.md#review-regressions-and-recoveries)
with `--history-days 30` on retained evidence packs. The timeline keeps
short failures visible even after a successful rerun. For each check,
see how long evidence was missing, failed or stale and when any open gap began.
Add `--max-gap-seconds 300` to flag an interruption longer than five
minutes even after the latest plan and receipt checks pass.
[Flag recurring gaps](tools/scorecard.md#flag-recurring-gaps) with
`--max-total-gap-seconds` and `--max-gap-count` when several short
interruptions would otherwise pass individually.
[Export the next checks](tools/scorecard.md#export-the-next-checks)
with `--write-suite next.yaml` to turn missing or expiring checks for the
selected techniques into a local regression suite.
[Renew the earliest deadlines first](tools/scorecard.md#renew-the-earliest-deadlines-first)
with `--expiring-only` to reserve that suite for passing checks about to expire.

## Three ways to run it

All three call the same Orchestrator. Anything the menu can do, `replicant run` can do headless.

### Headless CLI

`replicant list`, `replicant connect`, `replicant run`, `replicant scenario`,
`replicant validate`, and `replicant replay` cover the full workflow for
scripting and CI.

<img src="docs/images/cli-list.png" alt="Output of replicant list: a table of techniques with their IDs, names, detection use cases, log types, and ATT&CK mappings" width="860" />

### Rich terminal menu

`replicant menu` gives an interactive flow: connect to a collector (the same connect report `replicant connect --test` prints), select a technique or a multi-stage scenario, set intensity, duration, pacing and the event-time anchor (`now`, `default`, an epoch or ISO-8601), and watch a live run counter. An answer the run cannot use is asked again rather than ending the menu. The source -> destination path is printed before anything is sent.

### Web UI with an embedded terminal

`replicant web` serves a browser interface on port 9787.

```bash
pip install -e ".[web]"
(cd webui && npm install && npm run build)
replicant web        # http://127.0.0.1:9787/
```

To reach it from another machine on the segment, bind an address that machine can route to and open `http://<this-host>:9787/`:

```bash
replicant web --host 0.0.0.0 --no-browser
```

The launch token is printed on startup, persists in `~/.config/replicant/web-token` so the URL survives a restart, and is exchanged for an httpOnly `SameSite=Strict` session cookie by a server-side redirect before the SPA loads. The cookie contains a random session id, not the launch token, expires after 12 hours, and is invalidated by a server restart or `POST /api/session/logout`. Rotate the persistent launch token with `--rotate-token`. Add a hostname the UI should answer to with `--allowed-host`, repeatable.

Restrict where web callers may connect-test and send with `--collector-allow 10.0.20.0/24:514` (CIDR plus optional port, repeatable, IPv6 as `[2001:db8::/32]:6514`); unset, any destination is allowed and the server logs a warning. Behind a reverse proxy, name it with `--forwarded-allow-ips` so its `X-Forwarded-For` is trusted; by default no forwarded header is. A TLS collector's CA bundle for the web UI goes in the config directory's `ca/` folder and is named by file name. Validation evidence packs are kept to the newest `--evidence-keep` (default 20).

The console has six tabs in a top command bar: **Run workspace** (choose a technique, shape the run, and read its evidence and Wire view), **Coverage** (the catalog as ATT&CK swimlanes with a dossier per technique), **Collector** (set the syslog destination and send a test log that reports its network path), **Process logs**, **Documentation**, and **Terminal** when enabled. Status cells beside the tabs show the selected profile, the egress destination (`No collector` until one is set) and a UTC clock, and a footer repeats the rate cap and that emission is not evidence of SIEM receipt.

The Terminal tab is a real pseudo-terminal running the same `replicant menu` over a websocket, so the interactive menu is available inside the browser. Because it is a real PTY, it is **off by default** whenever anything but this machine can reach the UI: a non-loopback bind, a non-loopback `--allowed-host` (a reverse proxy), or `--collector-allow`. `--enable-terminal` turns it back on. The terminal child runs with a minimal environment and `REPLICANT_WEB_CONFINED=1`, under which the menu writes output files only to the run-output directory (`<manifest dir parent>/out`, by file name, symlinks refused), accepts a TLS CA bundle only as a file in `<config dir>/ca/` named by file name, and does not save collector profiles. The CLI and the Rich menu cover everything the tab does, so leaving it off costs nothing in the common case.

At 31 techniques the Coverage board lays the catalog out as ATT&CK tactic swimlanes in kill-chain order, one cell per technique; a technique mapped to several tactics appears under each, and the tactics no firewall log can express are named rather than drawn empty. Selecting a cell opens its dossier (objective, mapping, held and varied fields, benign baseline) without leaving the board; the dossier loads it into the run workspace. Above it, one filter box matches technique id, name, use case id, ATT&CK technique id, objective, and reviewed search aliases. For example, `one server many services` finds the vertical scan, and `first seen by this workstation` finds host-specific novelty. Matching is a local, case-insensitive phrase search; it does not call an AI service. Toggles narrow by log type (`traffic:forward`, `dns:dns-query`, `dns:dns-response`, `event:vpn`, `event:system`, `utm:ips`). The board cannot see live rule fires. Open a trusted [coverage snapshot](tools/coverage_snapshot.md) in the dossier to inspect local validation history, mapping gaps, independent pilot evidence and the two SCEN-005 plan joins. The file stays in your browser.

<img src="docs/images/webui-techniques.jpg" alt="The Coverage board: ATT&CK tactic swimlanes of technique cells, a filter box and log-type toggles, and the dossier for the technique in focus" width="900" />

The run workspace's **Full technique reference**, a disclosure below the run form,
exposes the resolved validation contract and selected-profile native fields.
Tier 0 and Tier 1 can be run from that panel;
the verdict vector keeps `NOT RUN` visually distinct from `PASS`, repeats the
tier limitations, and links to the authenticated evidence ZIP.

The vendor selector is locked from the moment run admission is requested and
while a locally started or server-reported run is active. Navigation also stays
on the Run workspace during admission, so the component receiving the response cannot
be detached. Before the potentially expensive plan preview, the browser submits
a client-generated idempotency key to `POST /api/run-admissions` and waits for
the server to acknowledge a `reserved` owner. `POST /api/runs` claims that same
identity as `admitting`, then promotes the same handle to `running` without an
unowned gap. The UI identifies `reserved` as an unclaimed request awaiting
start, while only `admitting` means the server is preparing the plan. A lost
reservation response is retried with the same key; a lost
start response is resolved through the admission status instead of a timer or a
guess from repeated empty active-run probes. The backend returns the resolved
vendor and admission identity with start, active-run, status, and conflict
responses. If that exact admission is already terminal, the UI retrieves its
run status so a fast completed run still displays its final count and manifest.
On reload, the UI aligns the selected profile and native catalog
metadata to that owner before presenting the restored run, and initial ownership
discovery fails closed if the server cannot answer. This keeps the live SSE
stream, Stop control, catalog, and terminal manifest attached to the profile that
started the run. The selector unlocks when the run reaches a terminal state and
the backend confirms no successor owns the active slot; a successor handoff
carries its vendor without an unlocked or mislabeled gap. A restored panel polls
that authoritative state through natural completion or a requested stop and
displays the latest rendered count and final manifest reported by the run. If a
local stream disconnects and its bounded status record is later evicted, the UI
keeps the previous owner locked while it reconciles the current active owner.
An early Stop cannot be cleared between worker scheduling and entry, and an SSE
stream remains open until its terminal item has been published to that reader.

The **Documentation** view renders the maintained reference material in `docs/` in the
browser: the offline-validation and run-manifest contracts, three vendor CEF references, the catalog
expansion research, and the all-round research correction. Those files ship with the repository rather than the
installed package, so the tab is populated from a git checkout or an editable
install and says so plainly if they are absent.

<img src="docs/images/webui-docs.jpg" alt="The Documentation view with the FortiGate CEF reference selected, showing its safety context, CEF header format, and field reference table" width="900" />

Advanced settings expose the event-time anchor as a control, `now` or `fixed`, defaulting to `now` for a live send and `fixed` for file output, and warns before the run if a live send is about to go out with a fixed anchor. See [Event times, and when to override the anchor](#event-times-and-when-to-override-the-anchor) for why that matters.

To run it as a service, `scripts/replicant-web.service` is a systemd unit template. Edit the user and the two paths at the top, then:

```bash
sudo cp scripts/replicant-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now replicant-web
sudo cat /opt/replicant/.config/replicant/web-token   # the token to open the UI with
```

The banner prints the token only when it is attached to a terminal. Under systemd, stdout is the journal, and `journalctl` is readable by root and the systemd-journal group, so the token is deliberately kept out of it and read from the file instead. CI runs the unit under a real systemd on every push and asserts exactly that, along with the restart behaviour and the token's permissions.

> **Keeping it loopback-only.** That is still the default: plain `replicant web` binds 127.0.0.1 and nothing else. To reach a loopback-only instance from your workstation, tunnel it rather than rebinding: `ssh -N -L 9787:127.0.0.1:9787 operator@sensor`.

A run streams live CEF while it emits, plots the emission rate, and updates a manifest that was written before emission began. The Wire view beside the readout lists the streamed events, dissects the selected line into syslog prefix, CEF header and extension fields with the profile's held keys marked, and shows the same line as bytes; selecting a field lights its bytes. Everything in it is parsed from the emitted line, so it shows exactly what left, not what the plan intended. The readout says `uncapped` here because this run has no collector: the events-per-second cap governs sending, so a dry run or a file-only run is not throttled and the rate goes as fast as the machine allows. Point the same run at a collector and the readout shows `cap 2000` instead.

<img src="docs/images/webui-run.jpg" alt="A completed no-send DNS tunneling run: 180,000 of 180,000 events emitted, an uncapped rate chart and manifest on the left, and the Wire view on the right with the event list, CEF dissection and hex bytes" width="900" />

The Terminal tab, when enabled, runs the Rich menu inside the browser:

<img src="docs/images/webui-terminal.jpg" alt="The embedded Terminal view running the Rich menu, with all 31 techniques and the technique, scenario, connection, vendor, seed, and quit prompts" width="900" />

The UI is an operations console: near-black surfaces separated by hairlines, silver text, saturated red reserved for the primary action, selection and live signal, and a banner at the top and bottom of every screen stating that the telemetry is synthetic and detection is unverified. Geist carries prose; JetBrains Mono carries technical values and field labels. The run workspace separates technique selection, settings, and output, with an adjacent signal preview; after a run, its evidence and the Wire view sit above the form. Navigation and profile changes retain draft settings and completed-run evidence. The design contract is [the silver-and-red design](docs/webui-silver-red-design.md).

Below 1024px the page scrolls normally, the workspace stacks, and navigation becomes a Menu disclosure. Wide CEF lines and reference tables scroll inside their own containers.

<img src="docs/images/webui-mobile.jpg" alt="The run workspace at 360 pixels wide, with the handling banner, a Menu disclosure, and stacked technique, profile, intensity, and duration controls" width="360" />

The frontend is React, Vite, TypeScript, and Tailwind with shadcn-style components.

For frontend development, run the backend and point Vite at it:

```bash
replicant web --port 9787 --no-browser
(cd webui && VITE_PROXY=http://127.0.0.1:9787 npm run dev)
```

Open the tokenized URL at Vite's port, for example
`http://127.0.0.1:5173/?token=<printed-launch-token>`. Vite proxies that one
bootstrap navigation to the backend for the cookie exchange, then serves the
clean redirect itself. `/api` and `/ws` remain proxied. The proxy deliberately
preserves the browser-facing `Host` header (`changeOrigin: false`) because
cookie-authenticated writes and terminal websockets require `Origin` and `Host`
to agree.

## Safety model

Safety is a design constraint, not a disclaimer. The guarantees below are enforced in code and covered by tests.

| Guarantee | How it is enforced |
|-----------|--------------------|
| Single destination | A run sends only to the collector the operator configures. There is no other socket target, and sends fail closed when no collector is set. |
| Synthetic entities only | Address pools are RFC1918 and IANA documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). A configuration that reaches outside these ranges is rejected at build time. DNS parents are drawn from the IANA documentation domains and the reserved `.invalid` TLD (RFC 6761). Replicant never resolves them and never emits an operator-owned or production domain. |
| No real behavior | The engine performs no I/O and issues no attack. It produces log strings; byte counts and attack names are field values. |
| Reputation content is out of scope by design | Because every address and domain is synthetic, nothing Replicant emits is on any threat list. Detections keyed on IP or domain reputation, Tor exit lists, newly registered domain feeds or certificate reputation cannot be exercised by this tool, and no catalog entry claims to. The catalog covers behavioural signals a rule can compute from the firewall record itself. |
| Rate limits | A configurable events-per-second cap protects the operator's own collector. A per-run `--rate` may lower that ceiling but cannot raise it. No two sends are ever closer than `1/cap`, and that floor is measured against the previous **actual** send rather than against a schedule, so it holds even when the host runs late. It composes with `--pace` rather than competing: pacing sets the shape of the run, the cap sets the floor on spacing. **The cap is applied by one process's emit loop, so the supported scope is one sending run per configuration directory**, and that is enforced rather than assumed: a second sending run is refused while the first holds the slot, naming the pid that has it. The slot is a lock file under `REPLICANT_CONFIG_DIR` (default `~/.config/replicant`), so it covers one user on one host; a service running with its own `REPLICANT_CONFIG_DIR` (the shipped systemd unit does) and an operator shell on the same host hold different slots and can both send. Point CLI runs on a service host at the service's directory if one cap must cover both. `--no-send` and file-only runs do not acquire the slot. A live collector send mirrored with `--to-file` does acquire it. Two *hosts* pointed at one collector are still two caps; nothing on this machine can see that. |
| Audit trail | Before any output opens, every run durably writes a `running` manifest recording its intent and planned count. It checkpoints the rendered-event count about once per second and atomically finalizes that same file with the terminal status and start/end times in UTC+04:00. An interruption before terminal finalization leaves the last durable non-terminal record; `partial` is true exactly when its durable rendered count is below `planned_event_count`. If the initial write fails, no telemetry is sent or written. A platform or filesystem without directory-entry `fsync` support is refused at preflight rather than silently weakening this power-loss guarantee. See [the run-manifest contract](docs/run-manifest.md). |
| Synthetic marker | On a non-loopback send, every line is stamped `flexString1Label=ReplicantSynthetic` (carrying the run id) by default, so lab data stays separable from production on a shared collector. It is off for a loopback or file-only (`--to-file --no-send`) run, where the golden line is the format oracle; `--no-marker` removes it and logs the override on a live send. `flexString1` is a flex slot none of the three vendor profiles use, so marking corrupts no field a detection reads. The manifest's `marker_attestation` records the decision. |

Replicant is a detection-lab tool, not a production SIEM component. Before sending to any shared collector, keep it on the lab side of the [deployment boundary](docs/deployment-boundary.md) and pre-authorize the destination, technique, entities, and window out of band. Preserve the run manifest and marker attestation as the durable execution and audit record.

The web server adds its own controls. It binds to loopback by default, and requires a credential on every protected API and websocket call: an explicit `Authorization: Bearer` header, `X-Replicant-Token` header, or `token` query parameter for programmatic clients, or an httpOnly `SameSite=Strict` session cookie for the browser. `/api/health` is intentionally public, and `/api/session/logout` is callable without a credential so a browser can clear or revoke any session it still presents. The launch URL's query token is used once to issue the cookie, then the server redirects to a clean URL before it serves any SPA JavaScript. Post-bootstrap browser traffic is cookie-only; the frontend never retains or replays the launch token. The server rejects any request whose `Host` is neither the bind address, nor loopback, nor a name passed to `--allowed-host`. Because the cookie is the one credential a browser attaches on its own, a state-changing request authenticated by the cookie must also carry a matching `Origin`; the websocket repeats those checks itself, since websocket scopes do not traverse HTTP middleware.

Binding to a routable address is supported and turns the embedded terminal tab off by default. `--no-auth` is refused outright on a non-loopback bind unless `--i-understand-this-is-unauthenticated` is also passed. The server speaks plain HTTP, so the token and the traffic are readable on the wire: put it on a management segment, or behind a TLS-terminating proxy named with `--allowed-host`.

The web server bounds what one caller can cost it: request bodies over 64 KiB are refused, one validation runs at a time and never beside a run, connect tests are limited to 10 per session per minute, and live event streams are capped at 16. The systemd unit runs under `ProtectSystem=strict` with only its config, manifests and output directories writable (the code and venv are read-only to it), `MemoryMax=1536M` and `TasksMax=256`; see [`docs/deployment-boundary.md`](docs/deployment-boundary.md).

## Optional authoring tools

From a source checkout with Replicant installed, `python -m tools.typesafe_authoring`
can suggest a technique from a description or review a coverage claim against the
catalog. Both commands preview the payload by default:

```bash
python -m tools.typesafe_authoring find "one server many services"
python -m tools.typesafe_authoring review REP-020 "This exercises WHOIS registration-age scoring."
```

With `TYPESAFE_API_KEY` exported, adding `--live` sends the supplied text and
selected catalog metadata to TypeSafe. These are separate source-checkout tools,
outside the Replicant wheel and its runtime. They return suggestions and evidence
for review; they do not run a technique or write detection rules. Local UI search
works without them. See [setup, output, and limits](docs/typesafe-authoring.md)
and the [initial experiment results](docs/typesafe-experiments-2026-09-16.md).

## Determinism and testing

To reproduce a CEF file, keep the generator version, seed, settings, vendor,
parameters and event-time anchor fixed. Use file-only output with synthetic
marking off for a byte comparison. Marking embeds a new run ID each time.

### Event times, and when to override the anchor

Read this before pointing Replicant at a SIEM for the first time.

Live collector sends default to the current time. File-only and offline runs keep the configured fixed anchor for reproducibility. Use an explicit epoch or ISO timestamp for historical replay. A SIEM that uses event time can exclude historical records from recent-window rules even when it received every record.

To make current event time explicit, use `--anchor now`.

```bash
replicant run REP-001 --anchor now --host 10.20.0.50 --port 514
replicant scenario run SCEN-001 --anchor now --host 10.20.0.50 --port 514
```

`--anchor` accepts `now`, an epoch, or an ISO-8601 timestamp (a naive value is read as UTC). Sending with an anchor more than two days from now prints a warning naming the drift, so this cannot bite you silently. Leave the anchor alone for `--to-file` artifacts and regression comparisons, where byte-identical output is the point.

The web UI exposes the same choice as an **Anchor** control in the run form, defaulting to `now` for a live send and `fixed` for file output, and shows the consequence before you start the run rather than after.

### Pacing: when the events actually leave

An event timestamp says when an event happened in the simulation. The
collector sees a separate arrival time. Check which clock your rule uses
before interpreting a missed alert.

- **Plan** follows the gaps between events and is the default for a collector.
  Replicant spreads events with the same timestamp across that second. A rate
  limit, a slow sender or a delayed network can stretch the arrival gaps.
- **Burst** preserves the timestamps and sends as quickly as the rate cap
  allows. An event-time rule may still match. An arrival-time rule sees a
  much shorter interval. Replicant warns if any timestamp is more than 60
  seconds ahead of its scheduled send.
- **Speed** scales both the event timestamps and the plan schedule. Use 1×
  for cadence tests. Faster settings are useful for checking transport.

The CLI and the web preview estimate the scheduled send time. The API fields
`projected_s` and `projected_by_pace` are zero without a collector. Rendering
and file I/O still take time. File-only runs default to burst. An explicit
`--pace plan` lets you adjust timestamps with `--speed` without waiting for
each event. Enabling both file and collector output keeps collector pacing.

Use `--rate` to lower the configured send ceiling for a run. The ceiling
still applies under both modes. The [timing checks](tasks/lab-test-runbook.md#phase-6-timing-fidelity-suite-i)
explain how to measure arrival spacing in an authorized lab.

### Syslog envelope and header time zone

The syslog header is RFC 3164 by default, matching FortiGate's own format. Its timestamp has no field for a time zone, so Replicant writes it in **UTC** by default. Before 2026-09-26 it was the sending host's local time, which a collector reading UTC saw as hours in the future on any host east of Greenwich.

```bash
replicant run REP-001 --anchor now --syslog-timezone local --host 10.20.0.50  # host local time
replicant run REP-001 --anchor now --syslog-format rfc5424 --host 10.20.0.50  # explicit offset
```

`--syslog-format rfc5424` writes a timestamp that carries its own offset. Both choices are also settings (`syslog_format`, `syslog_timezone` in `config.yaml`) and both are recorded in the run manifest.

### Duration: how much of the behaviour to emulate

Use `--duration` to shorten a REP-001 observation window while retaining
the preset cadence. Use `--speed` to keep the callbacks and compress the
gaps. Compare the rendered FortiGate timestamps offline in a fresh directory.

```bash
replicant run REP-001 --vendor fortigate --seed 1337 --intensity medium --controls positive --pace plan --no-send --to-file ./original.log
replicant run REP-001 --vendor fortigate --seed 1337 --intensity medium --controls positive --pace plan --duration 2h --no-send --to-file ./two-hours.log
replicant run REP-001 --vendor fortigate --seed 1337 --intensity medium --controls positive --pace plan --speed 6 --no-send --to-file ./speed-6.log
replicant run REP-001 --vendor fortigate --seed 1337 --intensity medium --controls positive --pace plan --speed 60 --no-send --to-file ./speed-60.log
```

| Output | Callbacks | First to last event (seconds) | Gaps (seconds) |
| --- | ---: | ---: | ---: |
| `original.log` | 243 | 14399 | 51 to 69 |
| `two-hours.log` | 122 | 7169 | 51 to 68 |
| `speed-6.log` | 243 | 2400 | 8 to 12 |
| `speed-60.log` | 243 | 240 | 0 to 2 |

These values apply to the positive stream at this seed. The two-hour
window ends just after the last callback. At 60×, whole-second rounding
gives some callbacks the same timestamp. The [manifest](docs/run-manifest.md)
reports variation in the compressed gaps for each selected stream.

Scenario duration scales stage offsets and windows. A stage pinned to an
absolute window can extend the result. For example, SCEN-001 may need to
wait for the next 00:00–06:00 window for REP-005. Check the manifest for
timing constraints.

### Run the checks

Use a source checkout with the development dependencies and the web UI
dependencies installed. The suites report their current totals on completion.

```bash
./.venv/bin/python -m pytest
(cd webui && npm test)
./.venv/bin/black --check replicant tests tools experiments/typesafe/run.py
./.venv/bin/ruff check replicant tests tools experiments/typesafe/run.py
./.venv/bin/mypy replicant tools experiments/typesafe/run.py
```

The loopback transport test stands up an in-process UDP, TCP, and TLS receiver, so continuous integration needs no external collector.

[Scenario regression](tools/regression.md#check-paired-scenario-plans) checks
stage counts, benign controls, measured joins and plan digests for every
scenario in the catalog.

The [offline CI policy](tools/regression.md#enforce-the-offline-ci-policy)
checks every low-preset plan, smoke field counts and synthetic REP-001
alert limits on relevant pull requests. It compares rule IDs and component
fingerprints with the current checkout and rejects reused run IDs.
Weekly and manual runs also
[match every catalog plan to a TCP loopback receipt](tools/regression.md#match-full-catalog-tcp-receipts).

## Roadmap

[Inventory private pilot files](docs/detection-specs/pilot-review.md#inventory-the-pilot-files)
to see what is missing before the paired review. The checklist reports
file status without exposing lab identifiers or scoring the detection.

The next milestone is a paired [REP-001 lab test](tasks/lab-test-runbook.md) against an owner-approved LogRhythm rule. Record the source type, parser and rule revisions, event-time mapping, received counts, positive alert, alert latency and a completed benign observation window. Missing evidence stays inconclusive.

[Calculate query bounds](docs/detection-specs/pilot-review.md#plan-an-observation-window) after each run. The calculation needs only the approved scope and that run's manifest.

[Check the current pilot scope](docs/detection-specs/pilot-review.md#check-the-current-pilot-scope)
before using an earlier result for the deployed rule and parser.

[Compare normal and assisted review times](docs/detection-specs/pilot-review.md#compare-decision-times)
to separate time to flag a regression from time spent on both decisions.

Use the [current workflows](#workflows-for-detection-engineers) for checkout tools.
The [September roadmap](docs/roadmap-2026-09.md), [earlier proposal review](docs/10x-roadmap-triage.md)
and [execution plan](tasks/detection-validation-roadmap.md) preserve historical
decisions. See the [release history](CHANGELOG.md) for tagged versions.

The Palo Alto and Check Point profiles remain beta. Verification of all three vendors requires real device captures. FortiGate golden lines were constructed from documentation.

## Prior art and positioning

Replicant is not the first synthetic log generator, and it does not claim to be. Two projects shaped its design: Cisco Talos EvidenceForge (MIT), a strong permissive engine that writes batch dataset files and is host-centric with Cisco ASA as its only firewall output, and summved/log-generator (GPL-3.0), which streams generic firewall CEF over syslog with ATT&CK chains. Neither code base is reused here.

Replicant's contribution is narrower and specific: next-generation-firewall-accurate CEF modeled on a real vendor schema, alignment with a specific SIEM's parser expectations, live streaming with realistic timing, an explicit safety model, and a technique catalog mapped to a specific detection pack.

The sharpest contrast is with on-wire test tools. AlphaSOC Network Flight Simulator (`flightsim`) is what a detection engineer usually reaches for to exercise network detections, and it works by emitting real DNS, HTTP, and other traffic to real external infrastructure. Replicant aims at the same class of network detections from the opposite side of the wire: it opens exactly one fail-closed socket to the operator's own collector and never touches real infrastructure, real hosts, or real DNS. Same detections in view, none of the wire risk. That safety model is the differentiator on shared or production-adjacent segments, and it is the axis where a log-strings-only generator is both stronger and safer than a traffic emitter.

## Attribution and license

This project uses MITRE ATT&CK. (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation. Use does not imply endorsement.

**Replicant is an independent project with no vendor affiliation.** It is not affiliated with, sponsored by, or endorsed by Fortinet, Palo Alto Networks, Check Point, Open Text (ArcSight/CEF), or Exabeam (LogRhythm). Fortinet, FortiGate and FortiOS are trademarks of Fortinet, Inc.; Palo Alto Networks and PAN-OS of Palo Alto Networks, Inc.; Check Point of Check Point Software Technologies Ltd. Those names appear here only to identify whose log format a given output imitates, which is the one thing a detection engineer needs to know about it. No vendor logos or brand assets are used.

Every record Replicant emits is fabricated: events that did not happen, on devices that do not exist, using RFC 1918 and IANA documentation addresses. The vendor reference documents in [`docs/`](docs/) were written from each vendor's public documentation, cited per file, and their sample lines are `[Constructed]` from the documented field rules rather than copied from vendor examples. That claim is verified, not just asserted: see [section 3 of the prior-art and licensing review](docs/prior-art-and-licensing.md).

Replicant is licensed under the [Apache License 2.0](LICENSE). Design acknowledgements and third-party notices are in [`NOTICE`](NOTICE). The design blueprint, the FortiGate CEF reference, and the prior-art review are in [`docs/`](docs/).
