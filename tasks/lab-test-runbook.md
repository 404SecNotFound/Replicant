# Lab test runbook: Replicant into a live LogRhythm

**Purpose.** Verify source identification, parsing, event time and rule behavior.
Project notes report raw CEF received by LogRhythm on 3 August 2026 as an
unidentified source. The paired rule outcome remains unconfirmed.

Use this with [UAT Suites H and I](uat-plan.md). Record the checkout commit,
operator, clock offset, source, parser revision and rule revision in a private
copy of the worksheet. Keep lab exports, addresses and credentials out of GitHub.
Before the first pilot run, prepare the [paired evidence review](../docs/detection-specs/pilot-review.md).
Missing exports leave the rule result inconclusive.

Use the [private inventory](../docs/detection-specs/pilot-review.md#inventory-the-pilot-files)
to track outstanding evidence as you collect it. Run
`python -m tools.pilot_inventory /private/pilot` from the checkout with
your own private directory. A complete inventory is ready for review.
Record the actual pilot outcome separately.

## Choose the right run

| Goal | Settings | Evidence |
|---|---|---|
| Check FortiGate field mapping | Isolated lab, `--no-marker` in Phase 1 | Source type, MPE policy and parsed fields |
| Check live event time | Omit the anchor or use `--anchor now` | Event, receipt and ingestion clocks |
| Exercise the stale warning | Supply an explicit historical anchor | Warning before the first send |
| Reconcile records | `--mark-synthetic` | Manifest, socket counters, raw and parsed rows by run ID |
| Test REP-001 | Medium, seed 1337, 15 minutes, original speed, one control at a time | Independent positive and benign observations |

Non-loopback sends are marked by default. The marker adds a CEF extension.
Confirm the marked form still parses before scoring a detector. Live sends
default to plan pacing. Keep historical and compressed runs outside the pilot.

## 0. Before you touch the lab (offline pre-flight)

Run these in a fresh directory with the CLI installed and default settings.
The commands use local files only.

```bash
# The build runs and the catalog loads.
replicant --version
replicant list

# The generator contract holds offline (Tier 0; proves nothing about a SIEM).
replicant validate REP-001 --tier plan

# Explicitly exercise the marked and unmarked file forms.
replicant run REP-001 --intensity low --seed 1337 --vendor fortigate --no-send --mark-synthetic --to-file ./pf-mark.log
grep -c 'flexString1Label=ReplicantSynthetic' ./pf-mark.log      # expect: all lines (98)
grep -o 'flexString1=RUN-[0-9A-Za-z-]*' ./pf-mark.log | sort -u  # expect: one run id
replicant run REP-001 --intensity low --seed 1337 --vendor fortigate --no-send --no-marker --to-file ./pf-plain.log
! grep -q 'flexString1' ./pf-plain.log                          # expect no match

# The Phase 4 pilot pair, rehearsed offline with the same bounded window.
replicant run REP-001 --intensity medium --duration 15m --seed 1337 --vendor fortigate --no-send --controls both     --to-file ./pf-both.log
replicant run REP-001 --intensity medium --duration 15m --seed 1337 --vendor fortigate --no-send --controls positive --to-file ./pf-pos.log
replicant run REP-001 --intensity medium --duration 15m --seed 1337 --vendor fortigate --no-send --controls negative --to-file ./pf-neg.log
wc -l ./pf-both.log ./pf-pos.log ./pf-neg.log   # both == pos + neg (measured 32 = 16 + 16)
```

Check the validation result, the single run ID on every marked line, its
absence on plain lines and the control counts. Resolve any discrepancies
before using the lab. Keep the manifest and validation card paths.

---

## Lab prerequisites (from Suite H entry criteria)

- A LogRhythm deployment you control and are authorised to send test data into.
  Use an isolated lab. Phase 1 intentionally omits the marker.
- A syslog collector reachable from the Replicant host. Note its IP; it is
  `<COLLECTOR>` below.
- Ability to search ingested events and inspect the assigned log source and MPE
  policy in the LogRhythm console.
- `tcpdump` on the Replicant host for the safety and timing captures.
- An operator-owned LogRhythm AIE rule or alarm corresponding to UC-001. The lab
  owner authors or enables it from `docs/detection-specs/REP-001.md` before the
  detection phases. Replicant does not generate, install, or tune AIE content. If
  no matching rule is available, parsing can still be measured, but the detection
  gate remains blocked.

**Run length.** The lab examples use bounded windows until Phase 6. Reserve
about four hours for the full low preset at original speed.

Set the destination to your authorized lab collector before running any of the
following commands. The address shown is an example.

```bash
COLLECTOR=10.20.0.50     # your lab collector IP
PORT=514
```

## Using the web UI during the lab  (added 2026-10-20)

Every phase below is driven from the CLI, and stays that way: two of the switches
the phases depend on do not exist in the web run form. The web UI (the operations
console since 2026-10-19, `docs/webui-silver-red-design.md`) is still useful beside
the CLI, as a reader and as a connectivity check.

**What the web UI cannot do, so these phases must use the CLI:**

- **Phase 1 (unmarked parsing).** A web run has no `--no-marker`. The marker
  follows the destination, so a web run to a non-loopback collector always carries
  `flexString1`, which is exactly what SIEM-02/03/04/10 must not see.
- **Phase 4 (`--controls`).** A web run has no `--controls` and always emits both
  streams, the attack and its benign foil. SIEM-08 and SIEM-09 need each stream
  alone.
- **The send slot is shared.** A web run and a CLI run that send to a collector
  under the same `REPLICANT_CONFIG_DIR` cannot run at the same time; the second is
  refused. Finish or stop one before starting the other.

**Where it helps:**

- **Phase 0.1, connectivity.** The **Collector** tab's *Send test log* runs the same
  probe as `replicant connect --test` and prints the source, route and destination
  beside its result. As with the CLI, a UDP send that reports no error still does
  not prove arrival; only the LogRhythm search does.
- **Phase 1.2 and Phase 3, reading what left.** After a web run, the run
  workspace's **Wire** view lists the streamed events and dissects the selected
  line into syslog prefix, CEF header and extension fields, with the profile's held
  keys marked, and shows the same line as bytes. Use it to read the exact field
  values and the `flexString1` run id of a marked run, then search LogRhythm for
  that id. It only shows runs started from that browser, and it is parsed from the
  emitted line, so it says what Replicant sent, never what LogRhythm received.
- **Choosing what to test.** The **Coverage** tab's dossier for each technique
  lists the held and varied fields on the selected profile and the benign baseline,
  which is the field list a rule should key on and the foil it must not fire on.

The banner does not update from lab searches. Use the paired review to record
a result scoped to those specific revisions.

---

## Phase 0 — Connectivity and clock

**Do this first. Everything downstream is meaningless if the clock is off.**

### 0.1 One benign line arrives  (SIEM-01)

```bash
replicant connect --vendor fortigate --host "$COLLECTOR" --port "$PORT" --transport udp --test
```

Expect exactly **one** benign `traffic:forward accept` line searchable in
LogRhythm. Record the ingestion lag. Zero means it never arrived; several means
something is wrong with the test path.

A successful UDP send confirms local handoff only. Use the receiving system to
establish arrival, then check source recognition and parsing separately.

### 0.2 Host clock offset  (TF-08)

```bash
# On the Replicant host AND the LogRhythm host, within the same few seconds:
date -u +%s
timedatectl | sed -n '1,4p'   # or: chronyc tracking
```

Offset must be under 2s. A ~19-minute offset was seen once and never explained; if
it reproduces, fix NTP before continuing and subtract the measured offset from
every timing reading in Phase 2 and Suite I.

---

## Phase 1 — Identity and parsing  (unmarked, FortiGate)

Use `--no-marker` explicitly in this isolated parsing test. Omitting
`--mark-synthetic` still leaves the default marker on for non-loopback sends.

### 1.1 Log source is FortiGate, and the MPE parses  (SIEM-02, SIEM-03)

```bash
replicant run REP-001 --vendor fortigate --intensity low --anchor now --duration 15m --no-marker \
  --host "$COLLECTOR" --port "$PORT" --transport udp
```

- SIEM-02: the log source must resolve as a **Fortinet FortiGate** syslog source,
  not Unknown and not a generic catch-all. Record the exact log source type and
  MPE policy. If unknown, check the source configuration, framing and header before assigning a cause.
- SIEM-03: the message must be **parsed and classified**, not shelved as
  Unidentified. Record the Common Event. Ingested-but-unparsed is a fail: it is
  invisible to every rule that keys on a field.

### 1.2 Field mapping matches the oracle  (SIEM-04)

Compare LogRhythm's parsed metadata for the REP-001 events, **field by field**,
against the table in `docs/fortigate-cef-reference.md`: src/dst IP, src/dst port,
protocol, action, bytes in/out, device identity. Any mismatch is a defect against
the reference doc; record which side is wrong before changing either. REP-001 is
egress. An inbound technique (REP-021, REP-043's inbound stage, REP-053) carries
the reversed interface pair, and on PAN-OS and Check Point the reversed zones,
since 2026-10-19; compare those against the inbound notes in each vendor
reference, not the egress table.

### 1.3 Check parser classification of candidate signature IDs  (SIEM-10)

```bash
NM="--vendor fortigate --seed 1337 --anchor now --no-marker --host $COLLECTOR --port $PORT"
replicant run REP-004 --intensity low --duration 1m $NM  # dns-query 54803 (about 2,400 lines)
replicant run REP-011 --intensity low --duration 2m $NM  # event:vpn tunnel-up 39947 (2 lines)
replicant run REP-028 --intensity low --duration 5m $NM  # event:system login success 32001, config change 44547
replicant run REP-007 --intensity low --duration 2m --controls positive $NM  # control: login-fail 39426 (confirmed)
```

Record how the parser classifies **54803**, **39947**, **32001** and **44547**.
Use 39426 as a comparison. Parser acceptance alone cannot confirm an appliance's
native identifier. Keep the vendor reference caveat until there is independent
device evidence.

## Phase 2. Event time

### 2.1 Compare default and explicit live time (SIEM-05)

```bash
replicant run REP-001 --vendor fortigate --intensity low --duration 15m --no-marker --host "$COLLECTOR" --port "$PORT"
replicant run REP-001 --vendor fortigate --intensity low --duration 15m --no-marker --anchor now --host "$COLLECTOR" --port "$PORT"
```

Both runs should carry current event times. Compare the parsed event time with
the source CEF timestamp and the recorded arrival time after clock correction.
Record ingestion lag separately. The fixed offline anchor is for reproducible
files and plans.

### 2.2 Supply an old timestamp explicitly (SIEM-06)

```bash
replicant run REP-001 --vendor fortigate --intensity low --duration 15m --mark-synthetic --anchor 1752586800 --host "$COLLECTOR" --port "$PORT"
```

Expect an anchor warning before emission when the timestamp is more than two
days from now. Search by marker and include the historical event-time window.
A recent-time search can miss every row even when the collector received them.

## Phase 3 — Count reconciliation  (uses the run id + marker)

Use a separate marked run to reconcile counts before testing the rule.

```bash
replicant run REP-001 --vendor fortigate --intensity low --duration 15m --anchor now --mark-synthetic \
  --host "$COLLECTOR" --port "$PORT" --transport udp
```

`--mark-synthetic` is the default for this send and is kept explicit. The CLI
prints the run id (`run id : RUN-...`), the manifest path and the validation card
path, and writes the run id into the manifest filename. In LogRhythm, full-text search the raw message for that exact run id
string.

- **SIEM-13**. Check that the final manifest is complete. Compare
  `planned_event_count`, rendered `event_count`, `send_stats.sends`, raw receipt
  and parsed rows separately. Reconcile the records by marker, timestamp,
  endpoints and multiplicity. A duplicate can hide a missing row even when
  totals agree. Inspect retries, parsing and query coverage before assigning a cause.
- **SIEM-12:** every matched event's src/dst must be RFC1918 or a documentation
  range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), and every domain string
  must stay under an IANA documentation domain or `.invalid`. Documentation
  domains can resolve; Replicant must perform no DNS lookup or connection to
  any emitted name.

> If the FortiGate MPE does not map `flexString1` into a named, searchable field,
> full-text search the raw log for the `RUN-` string instead. Whether the marker
> lands in a named field is itself worth recording for SIEM-03.

---

## Phase 4 — Does the detection work?  (uses `--controls`)

The lab owner enables the [REP-001 rule](../docs/detection-specs/REP-001.md).
Use the [pilot review procedure](../docs/detection-specs/pilot-review.md) for
the private scope file, manifests, exported rows and observation deadlines.
Retain final UDP, TCP or TLS manifests for the same collector. Before
reporting coverage, obtain a separate current scope file from the lab
owner. Keep the original scope with the paired evidence.
Keep each JSON key unique. If the review reports `DuplicateKey`, retain
the original file and repeat the export before drawing a conclusion.
Confirm the marker survives parsing before starting. Check the manifest's
`marker_attestation` on each run. A standing `no_marker` override takes precedence
over `--mark-synthetic`. Exclude any unmarked run from this review.
[Check the final records](../docs/detection-specs/pilot-review.md#check-final-manifests)
for complete send counters and matching completion timestamps before scoring.

### 4.1 The attack fires the rule  (SIEM-08)

```bash
replicant run REP-001 --vendor fortigate --mark-synthetic --intensity medium --seed 1337 --duration 15m --anchor now --pace plan --controls positive \
  --host "$COLLECTOR" --port "$PORT" --transport udp
```

The medium preset uses a nominal 60-second interval. A 15-minute run with
seed 1337 produces 16 positive callbacks. Use the run ID, event-time window
and `(src, dst, dpt)` pivot on the card. Record the parser and rule revisions,
matching alert, alert latency and observation deadline. Allow the query window
to complete and isolate rule state before testing the benign case.
Keep the syslog format and header time zone unchanged. The benign start
and event anchor must both fall after the last positive observation
second. If the windows overlap, preserve the records and repeat the pair.
Run `python -m tools.rep001_windows /private/pilot positive` after the
positive run to [plan the query](../docs/detection-specs/pilot-review.md#plan-an-observation-window).
Repeat with `negative` after the benign run. Record actual observation
times even when the search extends past the calculated minimum.

Use the original cadence. Compression rounds timestamps to whole seconds and
can change gap variation enough to invalidate this pilot.

### 4.2 The benign foil does NOT fire it  (SIEM-09)

```bash
replicant run REP-001 --vendor fortigate --mark-synthetic --intensity medium --seed 1337 --duration 15m --anchor now --pace plan --controls negative \
  --host "$COLLECTOR" --port "$PORT" --transport udp
```

`--controls negative` sends **only** the benign foil. The rule must stay quiet. Verify the benign events arrived, parsed and were in scope before crediting silence. Missing observations remain inconclusive. A matching benign alert is a false positive for this test.

For other techniques, use `replicant validate show REP-001 --json` with the
desired ID and inspect `negative_control.mode`. Only `standalone` cases emit a
separate benign stream. Embedded history, calibration and unsupported cases
cannot substitute for the pilot's matched pair.

## Phase 5. Check the egress boundary (SIEM-11, SIEM-12)

On an isolated test host, use the lab's approved network monitoring to compare
the run with an idle baseline. Restrict collection to the test window and
keep records private.

```bash
replicant run REP-001 --vendor fortigate --intensity low --duration 5m --anchor now --host "$COLLECTOR" --port "$PORT"
```

Confirm that Replicant sent only to the configured collector. Check that the
synthetic addresses and names occur as data in the logs and that Replicant
made no connections or DNS queries for the generated entities.

## Phase 6. Timing fidelity (Suite I)

Complete the clock, parsing and count checks first. Measure arrivals separately
for each run. Only the positive stream is selected here so gaps describe one
sequence. These timing experiments do not substitute for Phase 4.

```bash
# TF-01. Compare arrival spacing with a full timeline sent in a burst.
replicant run REP-001 --vendor fortigate --intensity low --seed 1337 --controls positive --anchor now --pace burst --host "$COLLECTOR" --port "$PORT"

# TF-02. Real-time pacing. Allow approximately four hours.
replicant run REP-001 --vendor fortigate --intensity low --seed 1337 --controls positive --anchor now --pace plan --host "$COLLECTOR" --port "$PORT"

# TF-05. Compression smoke test only.
replicant run REP-001 --vendor fortigate --intensity low --seed 1337 --controls positive --anchor now --pace plan --speed 60 --host "$COLLECTOR" --port "$PORT"

# TF-06. A shorter medium run retains the medium interval.
replicant run REP-001 --vendor fortigate --intensity medium --seed 1337 --controls positive --duration 2h --anchor now --pace plan --host "$COLLECTOR" --port "$PORT"
```

| Case | Planned records | Event span (seconds) | Gap range (seconds) |
|---|---:|---:|---|
| TF-01 | 49 | 14280 | 242 to 356 |
| TF-02 | 49 | 14280 | 242 to 356 |
| TF-05 | 49 | 238 | 4 to 6 |
| TF-06 | 122 | 7169 | 51 to 68 |

These are seed-specific input expectations. Compare send timing, parsed
timestamps and ingestion lag separately. A burst can carry future-dated events.
For TF-11 record the rule's configured time basis and late-event policy first.
An event-time rule may still match a burst. Only the positive and benign pair
tests specificity. See [Suite I](uat-plan.md) for interpretation.

## What to bring back

Keep a private case record with the software revision, both run IDs, marked
source type, MPE policy, rule and parser versions, counts at each stage,
query bounds, alert IDs and measured delay from the eighth positive callback.
Preserve failures and incomplete observations. Only the lab owner can establish
that the exports are complete and attributable to those runs.

Use the [offline pilot review](../docs/detection-specs/pilot-review.md) to check
the pair. For a missing result, inspect the [observation, receipt and mapping
diagnostics](../docs/detection-specs/pilot-review.md#diagnose-a-failed-or-incomplete-pair)
before interpreting silence. A pass applies to the observed lab configuration
and revisions only.

When reusing an earlier result, have the lab owner independently confirm
the deployed settings. Add [`--current-scope`](../docs/detection-specs/pilot-review.md#check-the-current-pilot-scope)
with the separate file to the private review. If settings changed, retain
the previous evidence and collect a fresh pair under the new scope.

Record any agreed [pilot acceptance limits](../docs/detection-specs/pilot-review.md#set-pilot-acceptance-limits)
for evidence age, first alert delay and repeat alerts. Retain the measured
verdict and the result under those limits together.
Add [`--actions-only`](../docs/detection-specs/pilot-review.md#prioritize-repairs)
to the same private review command to prioritize repairs. Verify the
evidence before tuning the rule. Keep the full report for attribution.
