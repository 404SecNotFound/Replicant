# Run manifest contract

This document defines the runtime contract for individual `RunManifest` and
`ScenarioManifest` JSON records. A manifest is execution and audit evidence. It
does not by itself prove that a person authorized the run or that a collector
received the events.

## Lifecycle

Request validation and deterministic planning happen first. An invalid request
or a planning failure produces no output and no manifest. Once planning succeeds,
the lifecycle is:

1. **Preflight.** Replicant exclusively creates a unique manifest with
   `status="running"` before it opens a collector socket or output file. The
   rendered-event count starts at zero, `planned_event_count` is the completed
   plan size, `ended_at` is `null`, and `updated_at` equals `started_at`. For a
   non-empty plan, `partial` starts as `true`. If this durable create fails, no
   telemetry is sent or written.
2. **Checkpoint.** A CEF record is counted immediately after rendering and before
   an event callback, file write, or collector send observes it. Replicant
   coalesces manifest replacements to about once per second. It also flushes dirty
   progress before a plan-paced wait that would carry the durable record beyond
   that cadence. Each checkpoint keeps `status="running"`, advances `updated_at`,
   and recalculates `partial`.
3. **Terminal replacement.** A handled completion, kill-switch stop, or emission
   error atomically replaces the same path with the exact in-memory count,
   `ended_at`, `updated_at`, terminal `status`, `partial`, and any bounded error
   description. An emission error is recorded and then re-raised unchanged. If
   finalization itself fails, the last confirmed durable record remains the audit
   baseline and the raised exception carries both that record and the later
   in-memory count.

A process or power interruption can leave `status="running"` with `ended_at=null`.
That non-terminal state is the crash signal. It does not follow that `partial`
must be true: all planned records may have rendered immediately before the
terminal replacement failed.

## Count semantics

| Field | Meaning |
|---|---|
| `planned_event_count` | Number of records in the completed plan before output begins. |
| `event_count` | Individual-run CEF records rendered so far. |
| `total_event_count` | Scenario-run CEF records rendered so far. |
| `controls` | Top-level selected stream for individual and scenario runs. Older individual records have unknown selection. Older scenarios default to `positive`. |
| `planned_control_counts` | Individual runs record planned `positive` and `negative` counts before output. Older records have unknown counts. |
| `emitted_control_counts` | Rendered counts by control at the last durable checkpoint or finalization. Their sum equals `event_count`. Collector receipt requires separate evidence. |
| `negative_event_count` | Scenario manifests only: benign foil events composed onto the timeline. Counted in `planned_event_count`, never in any stage's `event_count`. |
| `partial` | `true` exactly when the rendered count is below `planned_event_count`. |
| `send_stats` | Socket statistics for an individual or scenario run, or `null` when there was no collector. |

Rendered is deliberately not a synonym for sent or received. A record can render,
then encounter a callback, file, or transport failure. For a live run,
`send_stats.sends` counts records the emitter handed to the kernel;
`send_stats.bytes`, `errors`, and `oversize` describe that socket activity. UDP
handoff does not confirm collector receipt. Scenario manifests carry
`send_stats` too (added 2026-09-26; older scenario manifests have none).

`send_stats.reconnects` and `send_stats.resent` apply to TCP and TLS. When a
stream collector drops the connection mid-run, the emitter reconnects with a
bounded backoff (three attempts, waiting 0.5s, 1s, then 2s) and sends the record
whose send failed once more. Each successful reconnect increments `reconnects`
and each record sent again increments `resent`; every failed attempt, including
the original failure, increments `errors`. If all three attempts fail the run
ends with `status="error"` as before. **Limitation:** TCP has no application
acknowledgement, so records the kernel had already accepted, and that were still
buffered when the peer closed, are lost without any error reaching Replicant.
`sends` counts them as sent. Only the collector's own count can confirm delivery.

## Envelope and notes

| Field | Meaning |
|---|---|
| `syslog_format` | `rfc3164` or `rfc5424`, the envelope used on the wire, or `null` when there was no collector. |
| `syslog_timezone` | `utc` or `local`, the zone of the syslog header timestamp, or `null` when there was no collector. |
| `notes` | Preflight warnings recorded for audit (a list of strings, empty when there were none). |

RFC 3164 has no field for its timestamp's zone, so `syslog_timezone` is the only
record of which zone the header meant. It defaults to `utc`; before 2026-09-26
the header was host local time and these fields did not exist. RFC 5424 always
writes an explicit offset, so under `rfc5424` this field only says which offset
was written.

`notes` includes a warning when a timestamp would be more than 60 seconds
ahead of its scheduled send. For a single REP-001 run with `--speed` other
than 1, it also records the event count and coefficient of variation of
the rounded gaps for each selected stream, including file-only renders.
An undefined coefficient means there is no usable mean gap. These are
event-time calculations. Measure arrivals separately at the receiver.
Use `anchor_epoch` to check the original event-time anchor.

A run ended by SIGTERM (`systemd stop`, `docker stop`) finalizes exactly as a
kill-switch stop: `status="stopped"`, `ended_at` set, and `partial` by count. The
CLI and menu exit with status 143 afterwards.

`status` and `partial` answer different questions:

| `status` | Meaning |
|---|---|
| `running` | No terminal manifest replacement completed. |
| `done` | The orchestrator completed normally. |
| `stopped` | The kill switch ended the run. |
| `error` | Emission raised an error that was recorded before it was re-raised. |

An `error` record can have `partial=false` when all planned records rendered but a
later destination operation failed. A `running` record can also have
`partial=false` when all records rendered but finalization did not complete.

## Rate semantics

`Settings.eps_cap` is a positive hard ceiling for collector sends. A positive
per-run `--rate` or API rate may lower that ceiling but cannot raise it. Values
above the configured cap are rejected during request preflight.

The manifest `rate` field records the effective sending ceiling only when a
collector emitter is active. It is `null` for dry renders and file-only runs,
because those paths are unthrottled. A live run that also mirrors records with
`--to-file` is still a sending run, records the effective rate, and acquires the
host send lock. The send lock permits one collector-sending run per host and user;
it does not coordinate separate hosts aimed at the same collector.

## Durable publication

Replicant never updates manifest JSON in place:

- Initial publication writes and fsyncs a same-directory temporary file, links
  it to an unused final name with exclusive-create semantics, removes the
  temporary name, and fsyncs the parent directory.
- Checkpoints and terminal records write and fsync a new same-directory temporary
  file, atomically replace the established path, and fsync the parent directory.
- Newly created directory components are made from the top down and their parent
  entries are fsynced before the manifest is published.
- Readers therefore see either the previous complete JSON document or the next
  complete JSON document, never an in-place partial write.

The guarantee depends on the operating system and storage stack honoring file
and directory `fsync`. Replicant refuses known unsupported directory-fsync
platforms and filesystems during preflight rather than silently claiming the
stronger guarantee. It cannot detect storage hardware or mount configurations
that report successful flushes without honoring them.

## Preview scenario controls

```bash
replicant scenario show SCEN-005 --controls both --seed 1337 --json
replicant scenario show SCEN-003 --controls negative --seed 1337
```

`scenario show` uses the same plan builder as `scenario run`. Select the
same `--seed`, `--controls`, `--intensity`, `--anchor` and `--duration` when
comparing plans. Omitting intensity keeps each catalog stage's preset.
The preview defaults to the configured anchor. A sending run defaults
to the current time. Supply the same explicit epoch to reproduce timing.
No files or network output are required.

The JSON schema `replicant-scenario-preview-1` includes the scenario,
seed, effective anchor, requested duration, controls, planned total,
plan SHA-256 and coverage. Delivery and detection stay `not_run`.
The default text view prints the advisory. Both formats exit 1 for
an incomplete plan. An invalid request can also exit 1 with a diagnostic
on stderr and no report. Argument syntax errors exit 2.

Each preview and new scenario manifest includes these coverage fields.

- `stage_controls` lists the stage index, technique ID, effective intensity,
  planned positive and negative counts, `declares_negative` and `issues`.
  A stage without a declared benign stream is exempt from that expectation.
  At the default anchor, SCEN-005 with both controls at seed 1337 has
  171 positive and 208 negative records.
- `control_verdict` is `incomplete` for an empty plan, a truncated stage,
  a missing requested stream or an unexpected stream. Otherwise it is
  `complete`. This checks presence. It cannot establish control quality,
  external parsing or alert behavior. Run exit codes are unchanged.
- `covered_tactics` uses stages with positive records only. The timing and
  joins in the advisory describe the plan. A benign-only run has no
  covered tactics, even when its selected controls are complete.

Older manifests may lack per-stage control information. Treat it as
unknown. The planned counts remain fixed through checkpoint and terminal
writes even if the run stops after one record. Check `status`, `partial`
and `total_event_count` separately before using any run as evidence.

## Scenario advisory relationship

The scenario manifest follows the same preflight, checkpoint, and terminal
lifecycle. Its deterministic coverage data is present in the initial manifest.
The separate advisory Markdown file is written only after emission and manifest
finalization return without an emission error, including a handled stop. An error
manifest is therefore guaranteed when finalization succeeds; a paired advisory
is not.

The scenario-wide `negative_event_count` alone cannot establish that
each stage supplied its expected benign records. Earlier SCEN-001 and
SCEN-004 runs could omit the REP-005 comparison host. SCEN-002 could
omit REP-002 routine pairs. Regenerate those paired or negative fixtures
before comparing rule revisions. Stage counts still cover positives only.

## Validation evidence relationship

Tier 0 and Tier 1 validation runs use the same individual-run manifest lifecycle.
The manifest remains execution evidence only. Validation then writes a separate
bounded directory under `evidence/<run-id>/` for CLI defaults or
`web-evidence/<run-id>/` for web validation. Each directory contains the resolved contract,
validation result, observed telemetry sample, derived renderer mapping, report,
and replay recipe.

For Tier 0, `send_stats` is `null` and the report opening states that no collector
was configured. For Tier 1, `send_stats` describes handoff to the loopback
receiver only. Neither state proves a live collector accepted the records or a
SIEM rule fired. See [offline detection validation](offline-detection-validation.md)
for the eight-file evidence contract and replay semantics.
