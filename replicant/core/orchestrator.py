# Copyright 2026 Imran Hafeez (RZA)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Orchestrator.

Resolves a :class:`RunRequest` into a plan, feeds records through the vendor
profile and CEF serializer to the emitter and/or file sink, writes the run
manifest, and honors the kill switch (blueprint s6). Both the menu and the CLI
call the Orchestrator; no behavior lives only in the TUI.

Safety: sending fails closed when no collector is configured, and the only socket
peer is the configured collector.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from replicant import __version__
from replicant.audit.manifest import (
    human_summary,
    new_run_id,
    now_dubai_iso,
    update_manifest,
    write_advisory,
    write_manifest,
    write_scenario_manifest,
    write_validation_card,
)
from replicant.audit.validation_card import build_validation_card
from replicant.cef.serializer import to_cef
from replicant.config.settings import Settings, parse_duration
from replicant.core.models import (
    Catalog,
    CollectorProfile,
    EventRecord,
    RunManifest,
    RunRequest,
    RunStatus,
    ScenarioCatalog,
    ScenarioManifest,
    ScenarioRunRequest,
    ScenarioStageRecord,
    describe_error,
)
from replicant.core.pacing import (
    SPEED_WITHOUT_PLAN,
    Pace,
    compress_timeline,
    format_span,
    future_skew_warning,
    max_future_skew,
    projected_seconds,
    resolve_pace,
    send_offsets,
)
from replicant.core.sendlock import sending_lock
from replicant.entities.model import EntityModel
from replicant.obs.log import RateCounter, get_logger
from replicant.profiles.base import VendorProfile
from replicant.profiles.checkpoint import CheckPointProfile
from replicant.profiles.fortigate import FortiGateDevice, FortiGateProfile
from replicant.profiles.paloalto import PaloAltoProfile
from replicant.scenario.advisory import build_advisory
from replicant.scenario.composer import ComposedPlan, compose
from replicant.scenario.engine import ScenarioEngine, ScenarioPlan
from replicant.transport.filesink import FileSink
from replicant.transport.syslog import PathReport, SyslogEmitter, probe_collector

if TYPE_CHECKING:
    from replicant.validation.contract import ValidationContract
    from replicant.validation.verdict import ValidationResult

_log = get_logger("run")

ProgressCallback = Callable[[int, int], None]
EventCallback = Callable[[str, EventRecord], None]
ManifestCheckpointCallback = Callable[[int, int], None]
ManifestCheckpointWaitCallback = Callable[[float], None]

#: How far behind its plan the emit loop may fall before the schedule is moved
#: rather than caught up. One rate interval (0.5ms at the default cap) was the
#: old bound, and ordinary render plus send cost (about 0.7ms) tripped it on
#: every dense stretch, so each one pushed the rest of the run later: 1.24s late
#: after 15s at --speed 10, measured, and never recovered. Below this bound the
#: loop catches up at the rate floor, which keeps each event inside its own
#: second (the plan-pacing invariant); above it a real stall moves the baseline
#: so what follows keeps its shape.
_RESYNC_AFTER_S = 1.0

# Manifest fsyncs protect the audit trail but must not become the dominant load
# at the 2,000 EPS safety ceiling. In-memory progress is observed after every
# completed event; durable replacements are coalesced to about once per second,
# plus the mandatory initial and final writes.
_MANIFEST_CHECKPOINT_INTERVAL_S = 1.0

#: CEF extension key for the synthetic-data marker (settings.benign_marker).
#: flexString1 is CEF's customer custom-string field and is used by none of the
#: three vendor profiles, so the marker cannot overwrite a real device field.
#: cs1..cs6 are all taken by at least one profile (Palo Alto uses cs6), which is
#: why this uses a flex slot rather than a custom-string one.
SYNTHETIC_MARKER_LABEL_KEY = "flexString1Label"
SYNTHETIC_MARKER_KEY = "flexString1"
SYNTHETIC_MARKER_LABEL = "ReplicantSynthetic"


def synthetic_marker(run_id: str | None) -> dict[str, str]:
    """The two CEF extension fields that flag a line as Replicant lab data.

    The blueprint's "clear labeling option" (s58): a switch that stamps a marker
    so synthetic telemetry is separable from production in a shared collector. The
    value is the run id when there is one, so a marked line is both flagged
    synthetic and traceable to the run that produced it; without a run context
    (a preview sample) it is the literal ``synthetic``.
    """

    return {
        SYNTHETIC_MARKER_LABEL_KEY: SYNTHETIC_MARKER_LABEL,
        SYNTHETIC_MARKER_KEY: run_id or "synthetic",
    }


#: Hostnames that mean loopback without a DNS lookup. Replicant never resolves a
#: name (safety), so a name outside this set is treated as non-loopback.
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})


def _is_loopback_dest(host: str) -> bool:
    """True only when the destination is confidently loopback.

    Conservative by design: an IP literal is judged directly; the well-known
    loopback names are matched by name; anything else (a hostname we will not
    resolve, a malformed literal) is treated as NON-loopback. Marking a loopback
    line is harmless, but failing to mark a line that reaches a shared collector
    is the exact failure the default guards against, so ambiguity resolves to
    "mark it".
    """

    h = host.strip().lower()
    if h in _LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


@dataclass
class RunResult:
    manifest: RunManifest
    manifest_path: Path
    event_count: int
    plan: ScenarioPlan
    stopped: bool
    #: The analyst validation card written beside the manifest, or None on a run
    #: that raised before it could be written.
    card_path: Path | None = None

    @property
    def run_id(self) -> str:
        return self.manifest.run_id

    def summary(self) -> str:
        text = human_summary(self.manifest, self.manifest_path)
        if self.card_path is not None:
            text += f"\n  card        : {self.card_path}"
        return text


#: Attribute names used to carry a partial run record on a raised exception.
RUN_RECORD_ATTR = "replicant_run_record"


def attach_run_record(
    exc: BaseException,
    manifest: dict[str, Any],
    manifest_path: str,
    event_count: int,
    *,
    durable_event_count: int | None = None,
) -> None:
    """Attach the manifest of a failed run to the exception that ended it.

    Best effort by design: a few builtin exception types use ``__slots__`` and
    refuse new attributes. A diagnostic that raises while reporting a failure
    would replace the operator's real error with its own, which is strictly worse
    than the missing detail it was trying to add.
    """

    try:
        record: dict[str, Any] = {
            "manifest": manifest,
            "manifest_path": manifest_path,
            "event_count": event_count,
        }
        if durable_event_count is not None:
            record["durable_event_count"] = durable_event_count
        exc.__dict__[RUN_RECORD_ATTR] = record
    except (AttributeError, TypeError):  # pragma: no cover - slotted exception
        pass


def run_record_of(exc: BaseException) -> dict[str, Any] | None:
    """The partial record :func:`attach_run_record` left, if there is one."""

    record = getattr(exc, RUN_RECORD_ATTR, None)
    return record if isinstance(record, dict) else None


def _run_status(failure: BaseException | None, stopped: bool) -> RunStatus:
    """Which of the three ways a run can end. Failure outranks the kill switch:
    a run stopped *by* an error is an error, not a clean stop."""

    if failure is not None:
        return "error"
    return "stopped" if stopped else "done"


@dataclass
class _ManifestCheckpoint:
    """Coalesced durable progress for an already-published running manifest."""

    manifest: RunManifest | ScenarioManifest
    path: Path
    count_field: str
    planned_count: int
    count: int = 0
    last_write: float = 0.0
    control_events: Sequence[EventRecord] | None = None

    def _progress(self) -> dict[str, Any]:
        progress: dict[str, Any] = {
            self.count_field: self.count,
            "partial": self.count < self.planned_count,
        }
        if isinstance(self.manifest, RunManifest) and self.control_events is not None:
            counts = dict(self.manifest.emitted_control_counts or {})
            # Advance from the last durable checkpoint, including stopped/error paths.
            for index in range(self.durable_count, self.count):
                counts[self.control_events[index].control] += 1
            progress["emitted_control_counts"] = counts
        return progress

    def observe(self, count: int, total: int) -> None:
        """Remember exact progress; fsync it no more than about once a second."""

        self.count = count
        if total != self.planned_count:
            raise RuntimeError(
                f"manifest planned {self.planned_count} events but emitter reported {total}"
            )
        now = time.monotonic()
        if now - self.last_write < _MANIFEST_CHECKPOINT_INTERVAL_S:
            return
        self._persist()

    def flush_before_wait(self, wait_s: float) -> None:
        """Persist dirty progress before a wait would carry it past the cadence."""

        if wait_s <= 0.0 or self.count == self.durable_count:
            return
        now = time.monotonic()
        if now + wait_s - self.last_write < _MANIFEST_CHECKPOINT_INTERVAL_S:
            return
        self._persist()

    def _persist(self) -> None:
        """Durably replace the record with the latest observed count."""

        stamp = now_dubai_iso()
        next_manifest = self.manifest.model_copy(update={**self._progress(), "updated_at": stamp})
        update_manifest(next_manifest, self.path)
        # Only advance this reference after the durable update is confirmed. If
        # replace/fsync raises, ``manifest`` remains the last known durable record
        # that can safely be attached to the original transport exception.
        self.manifest = next_manifest
        # Measure from the completed fsync, not from before it. A slow filesystem
        # must reduce checkpoint frequency rather than cause catch-up writes.
        self.last_write = time.monotonic()

    def finalize(self, **updates: Any) -> RunManifest | ScenarioManifest:
        """Persist the exact terminal state, regardless of checkpoint cadence."""

        stamp = now_dubai_iso()
        final = {
            **self._progress(),
            "ended_at": stamp,
            "updated_at": stamp,
            **updates,
        }
        next_manifest = self.manifest.model_copy(update=final)
        update_manifest(next_manifest, self.path)
        self.manifest = next_manifest
        self.last_write = time.monotonic()
        return self.manifest

    @property
    def durable_count(self) -> int:
        """Progress stored in the last manifest whose fsync completed."""

        return int(getattr(self.manifest, self.count_field))


@dataclass
class PacingPreview:
    """What a run will cost on the wall clock, worked out before it starts.

    Plan pacing turns a three second run into a four hour one. That is the whole
    point of it and it must never be a surprise, so the CLI prints this before the
    first event and the web form shows it before the operator commits.
    """

    event_count: int
    #: The span the plan's own event times cover, before any compression.
    plan_span_s: int
    #: The span the rendered timestamps will actually claim. Equal to
    #: ``plan_span_s`` unless a speed compressed them, and the two differ for a
    #: reason worth showing: under burst the timestamps still claim the full span
    #: while delivery takes a fraction of a second, which is precisely why a burst
    #: run cannot satisfy a rule keyed on the interval between events.
    compressed_span_s: int
    #: How long delivery actually takes at this pace, speed and rate cap.
    projected_s: float
    #: The same figure for every pace, not only the selected one. A form that
    #: could price only the current choice would either show a stale number for
    #: the other option or blank it while a request is in flight, and the point of
    #: the control is to let an operator compare the two before committing.
    projected_by_pace: dict[str, float]
    pace: Pace
    speed: float
    #: Set when delivery at this pace would put events on the wire stamped more
    #: than ``FUTURE_TOLERANCE_S`` ahead of their own send time (burst with
    #: ``--anchor now`` is the common case). None when sending nothing.
    future_warning: str | None = None

    def describe(self) -> str:
        if self.pace == "plan":
            shape = "plan timeline" + ("" if self.speed == 1.0 else f" compressed {self.speed:g}x")
        else:
            shape = "burst, plan timeline ignored"
        return (
            f"pacing: {shape}. {self.event_count} events spanning "
            f"{format_span(self.plan_span_s)} of event time; this run will take "
            f"{format_span(self.projected_s)}."
        )


@dataclass
class ScenarioRunResult:
    manifest: ScenarioManifest
    manifest_path: Path
    advisory_path: Path
    event_count: int
    plan: ComposedPlan
    stopped: bool

    @property
    def run_id(self) -> str:
        return self.manifest.run_id


def build_profile(settings: Settings) -> VendorProfile:
    """Select the vendor profile from settings.vendor (blueprint s10, Phase 3).

    The single source of truth for the vendor -> profile mapping, shared by the
    Orchestrator and the web layer so the two cannot drift.
    """

    if settings.vendor == "paloalto":
        return PaloAltoProfile()
    if settings.vendor == "checkpoint":
        return CheckPointProfile()
    if settings.vendor == "fortigate":
        return FortiGateProfile(
            FortiGateDevice(
                byte_key_out=settings.byte_key_out,
                byte_key_in=settings.byte_key_in,
            )
        )
    raise ValueError(f"unknown vendor profile: {settings.vendor!r}")


def effective_identity(settings: Settings) -> tuple[str, str]:
    """(syslog hostname, accepted_as) an operator would see for these settings.

    Operator overrides on ``Settings`` win; otherwise the active vendor profile's
    own identity is used. Lets the web layer echo the same values a run records.
    """
    profile = build_profile(settings)
    return settings.hostname or profile.hostname, settings.accepted_as or profile.accepted_as


class Orchestrator:
    def __init__(
        self,
        catalog: Catalog,
        settings: Settings | None = None,
        profile: VendorProfile | None = None,
        entities: EntityModel | None = None,
        engine: ScenarioEngine | None = None,
    ) -> None:
        self.catalog = catalog
        self.settings = settings or Settings()
        self.entities = entities or EntityModel.build()
        self.engine = engine or ScenarioEngine()
        self.profile = profile or build_profile(self.settings)
        self._stop = threading.Event()
        #: What the last run's socket actually did, or None when it had no
        #: collector. Set by _emit on every exit path and read into the manifest.
        self.last_send_stats: dict[str, int] | None = None

    # -- vendor identity -------------------------------------------------------

    @property
    def syslog_hostname(self) -> str:
        """Syslog frame hostname: operator override, else the active profile's."""
        return self.settings.hostname or self.profile.hostname

    @property
    def accepted_as(self) -> str:
        """Log-source identity for the manifest: operator override, else the profile's."""
        return self.settings.accepted_as or self.profile.accepted_as

    # -- kill switch -----------------------------------------------------------

    def stop(self) -> None:
        self._stop.set()

    def reset(self) -> None:
        self._stop.clear()

    # -- connection test -------------------------------------------------------

    def build_test_event(self, *, eventtime: int | None = None) -> EventRecord:
        """A benign traffic:forward accept to a benign external (safety: no adversary).

        ``eventtime`` defaults to the configured anchor, which keeps
        ``/api/connect/test``'s preview and the unit tests deterministic. The live
        send passes the current time instead: see :meth:`send_test`.
        """

        return EventRecord(
            log_type="traffic",
            subtype="forward",
            action="accept",
            level="notice",
            eventtime=eventtime if eventtime is not None else self.settings.anchor_epoch,
            src=self.entities.internal_hosts[0],
            spt=51544,
            dst=self.entities.benign_external[0],
            dpt=443,
            proto=6,
            session_id=1000,
            out_bytes=8421,
            in_bytes=61325,
            extra={
                "policyid": "7",
                "service": "HTTPS",
                "app": "HTTPS",
                "trandisp": "snat",
                "duration": "122",
                "sentpkt": "64",
                "rcvdpkt": "58",
            },
        )

    def _mark(
        self, extension: dict[str, str], run_id: str | None = None, *, on: bool | None = None
    ) -> dict[str, str]:
        """Stamp the synthetic-data marker at this single choke point.

        ``on`` is the resolved per-destination decision from
        :meth:`_resolve_marker`, which the emit path computes once and passes in.
        When it is None (previews, the static test-line render), the decision
        falls back to ``settings.benign_marker`` so a preview still honours an
        explicit ``--mark-synthetic``. Applied here so every emitted line, sample
        and test line is marked identically regardless of vendor.
        """

        apply = self.settings.benign_marker if on is None else on
        if apply:
            extension = {**extension, **synthetic_marker(run_id)}
        return extension

    def _resolve_marker(
        self, *, send: bool, collector: CollectorProfile | None
    ) -> tuple[bool, str]:
        """Decide whether to stamp the marker on this run, and record why.

        Destination-conditional default (roadmap 2026-09 item 3): ON when the run
        has a non-loopback network send, where analyst de-confliction on a shared
        collector outranks a flex slot no detection reads; OFF when it does not (a
        loopback or file-only run, or ``--no-send``), where the golden line is the
        oracle and fidelity is what matters. A run that both sends live and writes
        a file marks both, so the file mirrors what went on the wire.
        ``--mark-synthetic`` (settings.benign_marker)
        forces it on everywhere; ``--no-marker`` (settings.no_marker) forces it
        off and is logged when it overrides a non-loopback send, because that is
        the case the default exists to protect. ``no_marker`` wins if both are set.

        Returns (marker_on, attestation) where attestation is the one line the
        manifest records so a run's marking decision is auditable after the fact.
        """

        non_loopback_send = send and collector is not None and not _is_loopback_dest(collector.host)
        if self.settings.no_marker:
            if non_loopback_send:
                # Reported as configuration intent, not as a claim that anything
                # was emitted: this resolves at plan time, before the send is even
                # attempted, so a run that never reaches the wire must not have
                # logged "emitted lines will not carry the tag".
                _log.warning(
                    "--no-marker is set for a non-loopback send to %s: lines reaching that "
                    "collector will NOT carry the %s tag, so this lab data will not be "
                    "separable from production there",
                    collector.host,  # type: ignore[union-attr]
                    SYNTHETIC_MARKER_LABEL,
                )
                # Only a non-loopback send is a real override: for loopback/file
                # the default was already off, so --no-marker overrode nothing and
                # the attestation must not claim it did.
                return False, "not applied (--no-marker override on a non-loopback send)"
            return False, "not applied (loopback, --to-file, or --no-send)"
        if self.settings.benign_marker:
            return True, f"applied: {SYNTHETIC_MARKER_LABEL} (forced by --mark-synthetic)"
        if non_loopback_send:
            return (
                True,
                f"applied: {SYNTHETIC_MARKER_LABEL} "
                f"(default for non-loopback send to {collector.host})",  # type: ignore[union-attr]
            )
        return False, "not applied (loopback, --to-file, or --no-send)"

    def build_test_line(self, *, eventtime: int | None = None, mark: bool | None = None) -> str:
        header, extension = self.profile.render(self.build_test_event(eventtime=eventtime))
        return to_cef(header, self._mark(extension, on=mark))

    def render_line(self, event: EventRecord, *, run_id: str | None = None) -> str:
        """Serialize one planned event to a CEF line via the active vendor profile."""
        header, extension = self.profile.render(event)
        return to_cef(header, self._mark(extension, run_id))

    def send_test(self, collector: CollectorProfile) -> bool:
        """Send one benign test line to the collector; return transport success.

        Stamped **now**, not with the deterministic anchor.

        The anchor exists so a seeded run reproduces byte for byte, which matters
        for ``--to-file`` artifacts and the golden tests. It is exactly wrong here.
        This datagram's whole job is to prove ingestion, and it was carrying an
        event time 381 days in the past while the syslog header said now: on a SIEM
        keying on parsed event time the operator's one proof lands over a year back
        and reads as never arriving. Found in a live LogRhythm capture, where the
        run events were correctly stamped and only the test was stale.
        """

        # A test line to a non-loopback collector is a real send to a shared
        # collector, so it follows the same destination-conditional marking as a
        # run: tagged by default off loopback, plain on loopback or under --no-marker.
        mark_on, _ = self._resolve_marker(send=True, collector=collector)
        line = self.build_test_line(eventtime=int(datetime.now(tz=UTC).timestamp()), mark=mark_on)
        try:
            with SyslogEmitter(collector, hostname=self.syslog_hostname) as emitter:
                _log.info("connect test: one benign line, stamped now")
                return emitter.send_test(line)
        except OSError as exc:
            # This is annotated ``-> bool`` and has to return one. ``__enter__``
            # calls ``connect()``, so a refused or unreachable collector escaped
            # the contract entirely and both callers' failure branches were
            # unreachable: the operator got a traceback where a "could not reach
            # the collector" message was already written and waiting.
            _log.warning("connect test failed: %s", describe_error(exc))
            return False

    def probe(self, collector: CollectorProfile) -> PathReport:
        """Send one benign line and report what that did and did not establish.

        The connect test for the CLI and the menu. It used to be :meth:`send_test`,
        whose bool read "test log sent" for a UDP datagram to a closed port. This
        is the same probe the web connection card uses, so all three surfaces give
        the same verdict with the same stated limits. Stamped now and marked the
        way a run to this destination would be, for the reasons :meth:`send_test`
        gives.
        """

        mark_on, _ = self._resolve_marker(send=True, collector=collector)
        line = self.build_test_line(eventtime=int(datetime.now(tz=UTC).timestamp()), mark=mark_on)
        _log.info("connect test: one benign line, stamped now")
        return probe_collector(collector, payload=line)

    def _make_emitter(self, collector: CollectorProfile) -> SyslogEmitter:
        """The emitter for a run, with the operator's framing applied.

        Framing is applied after construction and only when the object supports
        it, for the same reason ``stats`` is read with getattr below: the emitter
        is an injection point and test doubles implement only what they need.
        """

        emitter = SyslogEmitter(collector, hostname=self.syslog_hostname)
        configure = getattr(emitter, "configure_framing", None)
        if configure is not None:
            configure(
                syslog_format=self.settings.syslog_format,
                header_timezone=self.settings.syslog_timezone,
            )
        return emitter

    def _future_warning(
        self,
        events: Sequence[EventRecord],
        *,
        pace: Pace,
        speed: float,
        eps_cap: int,
        sending: bool,
    ) -> str | None:
        """Warn when events would reach a collector stamped in their own future.

        ``stale_anchor_warning`` checks the anchor alone, which is fine for plan
        pacing, where an event leaves when its timestamp says. Burst ignores the
        timeline, so ``--pace burst --anchor now`` delivered a four hour plan in
        seconds stamped up to four hours ahead, and nothing said so.
        """

        if not sending or not events:
            return None
        compressed = compress_timeline(events, speed)
        interval = 1.0 / eps_cap if eps_cap > 0 else 0.0
        offsets = send_offsets(compressed, pace=pace, interval=interval)
        skew = max_future_skew(compressed, offsets, time.time())
        return future_skew_warning(skew, pace=pace)

    # -- planning / running ----------------------------------------------------

    def build_plan(self, request: RunRequest) -> ScenarioPlan:
        technique = self.catalog.by_id(request.technique_id)
        duration_s = parse_duration(request.duration) if request.duration else None
        plan = self.engine.plan(
            technique,
            request.intensity,
            self.entities,
            request.seed,
            duration_override_s=duration_s,
            anchor_epoch=request.anchor_epoch or self.settings.anchor_epoch,
            param_overrides=request.param_overrides,
        )
        if request.controls != "both":
            # Filter to one control stream. Done here so the event count, the
            # preview, and the manifest all reflect what will actually be sent.
            keep = "negative" if request.controls == "negative" else "positive"
            plan.events = [event for event in plan.events if event.control == keep]
        return plan

    def validation_contract(self, technique_id: str) -> ValidationContract:
        """Resolve one packaged contract through the shared application boundary."""

        from replicant.validation.contract import load_contracts

        self.catalog.by_id(technique_id)
        return load_contracts(self.catalog).by_id(technique_id)

    def validate(
        self,
        request: RunRequest,
        *,
        tier: str = "plan",
        ingest_transport: str = "udp",
        evidence_root: str | Path | None = None,
        _drop_last_observed: bool = False,
    ) -> ValidationResult:
        """Run Tier 0 or Tier 1 validation through the shared orchestration path.

        The evaluator itself is pure. This method owns the surrounding run,
        transport, observation, manifest, and evidence I/O so CLI and web callers
        cannot acquire subtly different validation semantics.
        """

        from tempfile import TemporaryDirectory

        from replicant.evidence.pack import sample_indices, write_evidence_pack
        from replicant.validation.evaluator import evaluate_ingest, evaluate_plan
        from replicant.validation.receipt import fingerprint, reconcile
        from replicant.validation.receiver import LocalSyslogReceiver
        from replicant.validation.sources.file import FileLogSource

        if tier not in {"plan", "ingest"}:
            raise ValueError(f"unsupported validation tier: {tier!r}")
        if ingest_transport not in {"udp", "tcp"}:
            raise ValueError("ingest validation supports udp or tcp")
        technique = self.catalog.by_id(request.technique_id)
        contract = self.validation_contract(request.technique_id)
        run_id = new_run_id()
        observed_lines: list[str] = []
        observed_links = None

        base_updates: dict[str, Any] = {
            "controls": "both",
            "to_file": None,
            "pace": "burst",
            "speed": 1.0,
        }
        if tier == "plan":
            validation_request = request.model_copy(
                update={**base_updates, "no_send": True, "collector": None}
            )
            plan = self.build_plan(validation_request)
            selected = set(sample_indices(len(plan.events)))
            rendered = 0

            def sample(line: str, event: EventRecord) -> None:
                nonlocal rendered
                if rendered in selected:
                    observed_lines.append(line)
                rendered += 1

            run_result = self.run(validation_request, on_event=sample, run_id=run_id, plan=plan)
            validation = evaluate_plan(
                contract,
                run_result.plan,
                seed=validation_request.seed,
                entities=self.entities,
                run_id=run_id,
            )
        else:
            sent: list[bytes] = []

            def capture(line: str, event: EventRecord) -> None:
                sent.append(fingerprint(line))

            transport = ingest_transport
            with TemporaryDirectory(prefix="replicant-ingest-") as temporary:
                capture_path = Path(temporary) / "receiver.log"
                with LocalSyslogReceiver(capture_path, transport=transport) as receiver:  # type: ignore[arg-type]
                    collector = CollectorProfile(
                        name="validation-loopback",
                        host="127.0.0.1",
                        port=receiver.port,
                        transport=transport,
                    )
                    validation_request = request.model_copy(
                        update={
                            **base_updates,
                            "no_send": False,
                            "collector": collector,
                        }
                    )
                    marked_settings = self.settings.model_copy(
                        update={"benign_marker": True, "no_marker": False}
                    )
                    validation_orchestrator = Orchestrator(
                        self.catalog,
                        marked_settings,
                        profile=self.profile,
                        entities=self.entities,
                        engine=self.engine,
                    )
                    run_result = validation_orchestrator.run(
                        validation_request,
                        on_event=capture,
                        run_id=run_id,
                    )
                    receiver.wait_for_count(run_result.event_count)
                if _drop_last_observed:
                    lines = capture_path.read_text(encoding="utf-8").splitlines()
                    capture_path.write_text(
                        "\n".join(lines[:-1]) + ("\n" if len(lines) > 1 else ""),
                        encoding="utf-8",
                    )
                times = [event.eventtime for event in run_result.plan.events]
                window = (
                    (min(times), max(times))
                    if times
                    else (run_result.plan.anchor_epoch, run_result.plan.anchor_epoch)
                )
                source = FileLogSource(capture_path)
                receipt = reconcile(
                    source, run_id, window, sent, run_result.plan.events, contract, self.profile
                )
                observed_lines, observed_links = receipt.sample(
                    source, sample_indices(receipt.observed), run_result.plan.events
                )
            plan_validation = evaluate_plan(
                contract,
                run_result.plan,
                seed=validation_request.seed,
                entities=self.entities,
                run_id=run_id,
            )
            validation = evaluate_ingest(plan_validation, receipt)

        root = (
            Path(evidence_root)
            if evidence_root is not None
            else Path(self.settings.manifest_dir) / "evidence"
        )
        return write_evidence_pack(
            root,
            manifest=run_result.manifest,
            contract=contract,
            result=validation,
            events=run_result.plan.events,
            cef_lines=observed_lines,
            observed_links=observed_links,
            entities=self.entities,
            request=validation_request,
            technique=technique,
            profile=self.profile,
        )

    def run(
        self,
        request: RunRequest,
        on_progress: ProgressCallback | None = None,
        on_event: EventCallback | None = None,
        run_id: str | None = None,
        *,
        plan: ScenarioPlan | None = None,
        _reset_stop: bool = True,
    ) -> RunResult:
        # Generated once here so every surface shares one id: the CLI prints it,
        # the manifest records it, the web runner passes its handle id in so the
        # id an operator sees in a 409 resolves to a manifest on disk. Created
        # before anything can raise, so even a run that dies on connect writes a
        # manifest carrying the id it was known by.
        run_id = run_id or new_run_id()
        technique = self.catalog.by_id(request.technique_id)

        want_send = not request.no_send
        if want_send and request.collector is None and request.to_file is None:
            raise RuntimeError(
                "fail-closed: sending requested but no collector is configured and no --to-file "
                "was given. Configure a collector or use --to-file/--no-send."
            )
        send = want_send and request.collector is not None
        file_path = request.to_file

        # Direct callers reuse an orchestrator and therefore need a clean stop
        # event for each run. The web runner resets before publishing its handle
        # as stoppable, then passes False so an acknowledged early Stop cannot be
        # erased between thread.start() and worker entry.
        if _reset_stop:
            self.reset()
        self.last_send_stats = None
        # A caller that already built this plan (the web start path prices the
        # run first) passes it in; building is pure and seeded, so it is the
        # same plan, and large presets are expensive to build twice.
        if plan is None:
            plan = self.build_plan(request)

        target, transport = self._describe_target(request, send)
        eps_cap = self._effective_eps_cap(request.rate_override)
        pace = self._resolve_pace(request.pace, request.speed, sending=send)
        marker_on, marker_attestation = self._resolve_marker(send=send, collector=request.collector)
        notes = self._preflight_notes(
            plan.events, pace=pace, speed=request.speed, eps_cap=eps_cap, send=send
        )

        if request.technique_id == "REP-001" and request.speed != 1:
            # Compression rounds each event timestamp independently. Report the
            # resulting gaps, even if the original preset passed Tier 0.
            from statistics import fmean, pstdev

            rendered = compress_timeline(plan.events, request.speed)
            for control in ("positive", "negative"):
                times = [e.eventtime for e in rendered if e.control == control]
                if not times:
                    continue
                gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
                cv = pstdev(gaps) / fmean(gaps) if gaps and fmean(gaps) > 0 else None
                measured = f"{cv:.3f}" if cv is not None else "undefined"
                note = (
                    f"REP-001 {control} after compression: {len(times)} records, "
                    f"gap CV {measured} (pilot maximum 0.25). Use original cadence "
                    "for detection tests. Compressed timing is for transport checks."
                )
                _log.warning("%s", note)
                notes.append(note)

        started_at = now_dubai_iso()
        warmup = plan.warmup_note
        if plan.truncated:
            note = f"event stream truncated at engine max_events={self.engine.max_events}"
            warmup = f"{warmup}; {note}" if warmup else note

        # Establish the complete intent durably before opening a collector or a
        # destination file. A process/power failure after output begins therefore
        # leaves a discoverable ``running`` record with the planned count, rather
        # than making an already-sent synthetic run disappear from the audit trail.
        positives = sum(event.control == "positive" for event in plan.events)
        manifest = RunManifest(
            controls=request.controls,
            planned_control_counts={
                "positive": positives,
                "negative": len(plan.events) - positives,
            },
            emitted_control_counts={"positive": 0, "negative": 0},
            replicant_version=__version__,
            run_id=run_id,
            technique_id=technique.id,
            technique_name=technique.name,
            ndr_uc=technique.ndr_uc,
            intensity=request.intensity,
            seed=request.seed,
            params=plan.effective_params,
            entities=self.entities.summary(),
            target=target,
            transport=transport,
            accepted_as=self.accepted_as,
            event_count=0,
            planned_event_count=len(plan.events),
            started_at=started_at,
            ended_at=None,
            anchor_epoch=plan.anchor_epoch,
            warmup_note=warmup,
            pace=pace,
            speed=request.speed,
            vendor=self.settings.vendor,
            duration=request.duration,
            rate=eps_cap if send else None,
            send_stats=None,
            marker_attestation=marker_attestation,
            syslog_format=self.settings.syslog_format if send else None,
            syslog_timezone=self.settings.syslog_timezone if send else None,
            notes=notes,
            status="running",
            partial=bool(plan.events),
            updated_at=started_at,
            error=None,
        )
        # Deliberately outside the emission try block: if this preflight write or
        # its fsync fails, no connect/send/file-open may occur.
        manifest_path = write_manifest(manifest, self.settings.manifest_dir)
        checkpoint = _ManifestCheckpoint(
            manifest=manifest,
            path=manifest_path,
            count_field="event_count",
            control_events=plan.events,
            planned_count=len(plan.events),
            last_write=time.monotonic(),
        )

        stopped = False
        failure: BaseException | None = None
        try:
            # F-08. The eps cap is enforced by this loop, so it is per process:
            # two sending processes deliver twice the cap and neither is doing
            # anything wrong. The supported scope is one sending run per host,
            # and this is where that is enforced rather than merely stated. Held
            # across the whole emit, and only when a collector is actually in
            # play: --no-send and file-only runs cannot exceed anything. A live
            # send mirrored with --to-file still holds the lock.
            with ExitStack() as guard:
                if send:
                    guard.enter_context(sending_lock())
                count, stopped = self._emit(
                    plan.events,
                    send=send,
                    collector=request.collector,
                    to_file=file_path,
                    eps_cap=eps_cap,
                    pace=pace,
                    speed=request.speed,
                    on_event=on_event,
                    on_progress=on_progress,
                    on_checkpoint=checkpoint.observe,
                    on_checkpoint_wait=checkpoint.flush_before_wait,
                    run_id=run_id,
                    mark=marker_on,
                )
                # Compatibility with injected/test emitters that return a count
                # but predate the per-event checkpoint callback.
                checkpoint.count = count
        except BaseException as exc:  # noqa: BLE001 - recorded, then re-raised unchanged
            failure = exc
        try:
            finalized = checkpoint.finalize(
                status=_run_status(failure, stopped),
                error=describe_error(failure) if failure is not None else None,
                send_stats=self.last_send_stats,
            )
        except BaseException as finalization_error:  # noqa: BLE001 - audit I/O can fail
            original = failure or finalization_error
            attach_run_record(
                original,
                checkpoint.manifest.model_dump(),
                str(manifest_path),
                checkpoint.count,
                durable_event_count=checkpoint.durable_count,
            )
            if failure is not None:
                failure.add_note(
                    "manifest finalization also failed: " + describe_error(finalization_error)
                )
                raise failure from finalization_error
            raise
        assert isinstance(finalized, RunManifest)
        manifest = finalized
        count = checkpoint.count
        if failure is not None:
            # Recorded, then raised unchanged. The caller still sees the original
            # exception and its traceback; the manifest is a side effect, not a
            # replacement for the error.
            #
            # The record is attached to the exception rather than wrapped in a new
            # one, because the caller has no other way to find it: the whole point
            # of re-raising unchanged is that the operator sees their real error.
            # The web runner reported manifest=None and event_count=0 on failure
            # while a complete partial manifest sat on disk, which quietly undid
            # half of what F-02 was for.
            attach_run_record(
                failure,
                manifest.model_dump(),
                str(manifest_path),
                count,
                durable_event_count=count,
            )
            raise failure
        # Roadmap item 7: a copy-pasteable analyst card beside the manifest, so an
        # ad-hoc run does not leave the pivot, window and expected rule to be
        # reverse-engineered from raw JSON. Marker-aware: a marked run's card can
        # key its find-events search on the run id.
        #
        # Built from what ACTUALLY went out, not the raw plan: compress_timeline
        # applies --speed (a copy _emit made and never wrote back to plan.events),
        # and a graceful stop truncates the tail, so slice to the emitted count. A
        # card whose window or count disagreed with the wire would send the analyst
        # hunting for events that were never emitted.
        emitted = compress_timeline(plan.events, request.speed)[:count]
        card_path: Path | None = None
        try:
            card_path = write_validation_card(
                build_validation_card(technique, emitted, manifest, marked=marker_on),
                manifest_path,
            )
        except OSError as exc:
            # A secondary artifact must never fail a send that already completed and
            # whose manifest is already on disk.
            _log.warning("could not write the validation card: %s", describe_error(exc))
        return RunResult(manifest, manifest_path, count, plan, stopped, card_path)

    def _preflight_notes(
        self,
        events: Sequence[EventRecord],
        *,
        pace: Pace,
        speed: float,
        eps_cap: int,
        send: bool,
    ) -> list[str]:
        """Warnings worth a line in the manifest, logged as they are recorded."""

        notes: list[str] = []
        future = self._future_warning(events, pace=pace, speed=speed, eps_cap=eps_cap, sending=send)
        if future is not None:
            _log.warning("%s", future)
            notes.append(future)
        return notes

    def _emit(
        self,
        events: list[EventRecord],
        *,
        send: bool,
        collector: CollectorProfile | None,
        to_file: str | None,
        eps_cap: int,
        pace: Pace = "burst",
        speed: float = 1.0,
        on_event: EventCallback | None = None,
        on_progress: ProgressCallback | None = None,
        on_checkpoint: ManifestCheckpointCallback | None = None,
        on_checkpoint_wait: ManifestCheckpointWaitCallback | None = None,
        run_id: str | None = None,
        mark: bool = False,
    ) -> tuple[int, bool]:
        """Render + send/write a list of events. Shared by run() and run_scenario().

        ``mark`` is the resolved synthetic-marker decision for this destination
        (see :meth:`_resolve_marker`), applied uniformly to every line the run
        emits, whether it goes to the sink, the emitter, or both.
        """
        # Compression moves the event times, not only the schedule, so it has to
        # happen before anything renders. See replicant.core.pacing.
        events = compress_timeline(events, speed)
        count = 0
        stopped = False
        sink = FileSink(to_file) if to_file else None
        emitter = self._make_emitter(collector) if send and collector is not None else None
        total = len(events)
        rate = RateCounter()
        total_sends = 0
        total_bytes = 0
        # A run with no destination renders every event and delivers none of them.
        # It is legitimate (a dry render still produces a plan, a count and a
        # manifest) but it is indistinguishable from a working run unless it says
        # so: the event stream, the progress and the events-per-second readout are
        # all identical, because they measure rendering rather than delivery.
        #
        # This cost a live lab session. A run reported 921 events per second while
        # tcpdump saw nothing, because the destination switch was off and nothing
        # anywhere said so. WARNING rather than an exception, since refusing would
        # break dry renders that legitimately want no output.
        if emitter is None and sink is None:
            _log.warning(
                "no destination: rendering %d events and sending none. Nothing will reach a "
                "collector and nothing will be written to disk. The events-per-second figure "
                "below measures rendering, not delivery. Enable a collector or a file.",
                total,
            )
        elif emitter is None and sink is not None:
            _log.info("writing %d events to %s, not sending to any collector", total, to_file)

        if emitter is not None and events:
            # The anchor is the first thing to check when a SIEM shows nothing, so
            # it goes on the record at the start of every live run rather than
            # being something the operator has to remember they chose.
            first = datetime.fromtimestamp(events[0].eventtime, tz=UTC)
            drift_days = (datetime.now(tz=UTC) - first).days
            # `drift_days` is now minus the event time, so a POSITIVE value means
            # the events are historical. This read "%d days from now", which
            # described the default historical anchor as future-dated: the exact
            # opposite of the truth, in the first thing an operator checks when a
            # SIEM shows nothing. `stale_anchor_warning` in settings.py has always
            # phrased this correctly; this line did not.
            direction = "in the past" if drift_days > 0 else "in the future"
            _log.info(
                "live run: %d events, eps_cap=%d, first eventtime %s UTC (%d days %s)",
                total,
                eps_cap,
                first.strftime("%Y-%m-%d %H:%M:%S"),
                abs(drift_days),
                direction,
            )
            if abs(drift_days) >= 2:
                _log.warning(
                    "event time is %d days %s while the syslog header is stamped now. "
                    "A SIEM keying on parsed event time will not match recent-window rules, "
                    "and the events will look absent rather than late. Use anchor 'now'.",
                    abs(drift_days),
                    direction,
                )
        try:
            if sink is not None:
                sink.open()
            if emitter is not None:
                emitter.connect()
            # Each event waits for its own slot. Two things decide that slot.
            #
            # The rate cap is the flood guard: no two sends are ever closer than
            # 1/eps_cap. It replaced a fixed-window limiter that a live LogRhythm
            # test caught doing two wrong things at once. It only throttled on
            # REACHING the cap, so a run shorter than the cap was never paced at
            # all: 1000 events against a cap of 2000 left as 670 KB in about 0.4
            # seconds, measured, with zero send errors and nothing arriving. And
            # when it did engage it delivered the second's budget as a spike then
            # slept, which is not what a firewall does and not what a receive
            # buffer expects.
            #
            # The pace decides the shape. Burst asks only for the cap. Plan
            # reproduces the gaps the plan itself holds, which is the difference
            # between a beacon and a snapshot of one: the same lab test delivered
            # 49 events in 3 seconds carrying 238 minutes of event times, so any
            # rule keyed on the interval between callbacks had nothing to match.
            #
            # Both arrive as one precomputed list of offsets from the first send.
            # The arithmetic, and its tests, are in replicant.core.pacing.
            interval = 1.0 / eps_cap if eps_cap > 0 else 0.0
            offsets = send_offsets(events, pace=pace, interval=interval)
            # Past this much lag the baseline moves to now, leaving every
            # remaining gap intact; below it the loop catches up, never faster
            # than the rate floor. See _RESYNC_AFTER_S for why it is not one
            # interval any more.
            resync_after = max(_RESYNC_AFTER_S, interval)
            started = time.monotonic()
            # The time of the last actual send, which is what safety rule 4 is
            # really about. The offsets alone are only a plan: once real work runs
            # late, consecutive events whose slots have both passed would fire back
            # to back and the cap would be a number in a log line rather than a
            # property of the wire. Measured from the send, so it holds whatever
            # rendering costs.
            last_sent: float | None = None
            if emitter is not None and total:
                _log.info(
                    "pacing %d events: %s, cap %d/s, projected wall clock %s",
                    total,
                    (
                        f"plan timeline at {speed:g}x"
                        if pace == "plan"
                        else "burst, plan timeline ignored"
                    ),
                    eps_cap,
                    format_span(projected_seconds(offsets)),
                )
            for index, event in enumerate(events):
                if self._stop.is_set():
                    stopped = True
                    break
                # Wait for this event's slot BEFORE rendering it, not after.
                #
                # The wait used to sit between the render and the send. That was
                # harmless while every gap was a few milliseconds and is not once a
                # gap can be minutes: the event stream, the progress count and the
                # events-per-second readout would all race ahead of delivery. That
                # is the same "the readout measures rendering, not delivery" defect
                # that cost a live session. Waiting first makes the whole iteration
                # advance at the rate the collector is actually being fed.
                if emitter is not None and offsets:
                    plan_due = started + offsets[index]
                    due = plan_due if last_sent is None else max(plan_due, last_sent + interval)
                    now = time.monotonic()
                    if due > now:
                        # Event.wait, not time.sleep: a plan-paced gap can be
                        # minutes long and the kill switch has to be able to end it
                        # rather than being noticed whenever the sleep happens to
                        # finish.
                        if on_checkpoint_wait is not None:
                            on_checkpoint_wait(due - now)
                        remaining = due - time.monotonic()
                        # Even if the fsync consumed the whole remaining gap,
                        # wait(0) must still sample a stop requested during it.
                        if self._stop.wait(max(0.0, remaining)):
                            stopped = True
                            break
                        now = time.monotonic()
                    # Behind the plan by more than the resync bound: move the
                    # baseline to now so every REMAINING gap survives intact.
                    #
                    # The lag is measured against the plan's own deadline and not
                    # against `due`. Once the loop runs late the rate floor sets
                    # `due` to roughly now, so a test against `due` reads a lag of
                    # zero, never fires, and the schedule quietly pays the delay
                    # back by squeezing the gaps that follow. A stall has to move
                    # the run later, not distort the shape after it, because
                    # reproducing that shape is the whole reason for plan pacing.
                    if now - plan_due > resync_after:
                        started = now - offsets[index]
                header, extension = self.profile.render(event)
                line = to_cef(header, self._mark(extension, run_id, on=mark))
                count += 1
                # The manifest contract counts rendered CEF records. Record that
                # fact before any optional destination observes the line: an SSE
                # callback, file mirror, or collector can fail independently after
                # rendering succeeds. The callback coalesces durable writes, so
                # this does not imply one fsync per event.
                if on_checkpoint is not None:
                    on_checkpoint(count, total)
                if on_event is not None:
                    on_event(line, event)
                if sink is not None:
                    sink.write(line)
                if emitter is not None:
                    # The framed size, which only the emitter knows: the syslog
                    # envelope adds a PRI, a timestamp and a hostname to the CEF
                    # payload, so len(line) would understate what goes on the wire.
                    sent_bytes = emitter.send(line, level=event.level)
                    last_sent = time.monotonic()
                    rate.add(sent_bytes)
                    total_sends += 1
                    total_bytes += sent_bytes
                    # Once a second, what actually went out. Bytes beside the count,
                    # so "sent" can be checked against what the collector received.
                    if rate.due():
                        sent, byte_count, _, elapsed = rate.take()
                        _log.info(
                            "emitted %d events (%d bytes) in %.2fs; cumulative %d sends, %d bytes",
                            sent,
                            byte_count,
                            elapsed,
                            total_sends,
                            total_bytes,
                        )
                if on_progress is not None and count % 100 == 0:
                    on_progress(count, total)
        except KeyboardInterrupt:
            stopped = True
        finally:
            # One final callback with the real total. The cadence above only fires
            # on multiples of 100, so a 250-event run reported 200 as its last
            # word and every consumer sat at 80% on a finished run. Emitted in
            # `finally` so a stop or a transport failure also gets a true count
            # rather than leaving the last round number standing.
            if on_progress is not None and count % 100 != 0:
                on_progress(count, total)
            if sink is not None:
                sink.close()
            if emitter is not None:
                # Captured before close, and on every exit path, so a run that
                # failed part-way still records what its socket actually did.
                # `event_count` counts events rendered; this counts datagrams the
                # kernel accepted, and the two differing is the interesting case.
                # getattr, not emitter.stats: the emitter is an injection point
                # and several test doubles implement only send/close. Requiring a
                # stats attribute would make this record cost every future fake a
                # field it does not otherwise need.
                stats = getattr(emitter, "stats", None)
                if stats is not None:
                    self.last_send_stats = stats.as_dict()
                emitter.close()
        return count, stopped

    def preview_pacing(
        self, request: RunRequest, *, sending: bool, plan: ScenarioPlan | None = None
    ) -> PacingPreview:
        """How long this run will take, and refuse it now if it cannot be run.

        Reuse an existing plan where possible to avoid building large presets twice.
        """

        if plan is None:
            plan = self.build_plan(request)
        return self._pacing_preview(
            plan.events,
            pace=request.pace,
            speed=request.speed,
            rate_override=request.rate_override,
            sending=sending,
        )

    def preview_scenario_pacing(
        self,
        request: ScenarioRunRequest,
        scenario_catalog: ScenarioCatalog,
        *,
        sending: bool,
    ) -> PacingPreview:
        """The same, for a scenario. A scenario is a longer timeline, so the
        duration matters there more than for a single technique, not less."""

        composed = compose(
            scenario_catalog.by_id(request.scenario_id),
            self.catalog.by_id,
            self.engine,
            request.seed,
            request.anchor_epoch or self.settings.anchor_epoch,
            self.entities,
            intensity_override=request.intensity_override,
            duration_s=parse_duration(request.duration) if request.duration else None,
            controls=request.controls,
        )
        return self._pacing_preview(
            composed.events,
            pace=request.pace,
            speed=request.speed,
            rate_override=request.rate_override,
            sending=sending,
        )

    def _pacing_preview(
        self,
        events: Sequence[EventRecord],
        *,
        pace: Pace | None,
        speed: float,
        rate_override: int | None,
        sending: bool,
    ) -> PacingPreview:
        resolved = self._resolve_pace(pace, speed, sending=sending)
        eps_cap = self._effective_eps_cap(rate_override)
        # The cap protects a collector and `_emit` waits only when an emitter is
        # present. A file/dry preview must not price a limiter that the run will
        # never apply.
        interval = 1.0 / eps_cap if sending and eps_cap > 0 else 0.0
        compressed = compress_timeline(events, speed)
        # Burst reads only the count, so compression cannot change its figure.
        by_pace = {
            "plan": projected_seconds(send_offsets(compressed, pace="plan", interval=interval)),
            "burst": projected_seconds(send_offsets(events, pace="burst", interval=interval)),
        }
        future = self._future_warning(
            events, pace=resolved, speed=speed, eps_cap=eps_cap, sending=sending
        )
        return PacingPreview(
            event_count=len(events),
            plan_span_s=(events[-1].eventtime - events[0].eventtime) if events else 0,
            compressed_span_s=(
                (compressed[-1].eventtime - compressed[0].eventtime) if compressed else 0
            ),
            projected_s=by_pace[resolved],
            projected_by_pace=by_pace,
            pace=resolved,
            speed=speed,
            future_warning=future,
        )

    def _resolve_pace(self, pace: Pace | None, speed: float, *, sending: bool) -> Pace:
        """Pick the pace, and refuse a speed that could not do anything.

        The request model already rejects an explicit ``pace='burst'`` beside a
        speed. This catches the case a field validator cannot see: no pace named at
        all, resolving to burst because the only destination is a file, with a
        speed that would then be silently discarded. A control whose output cannot
        change is decoration, so it is an error rather than a no-op.
        """

        resolved = resolve_pace(pace, sending=sending)
        if resolved == "burst" and speed != 1.0:
            raise RuntimeError(SPEED_WITHOUT_PLAN)
        return resolved

    def _effective_eps_cap(self, rate_override: int | None) -> int:
        """Resolve a per-run slowdown without letting it raise the safety ceiling."""

        configured = self.settings.eps_cap
        if rate_override is not None and rate_override > configured:
            raise RuntimeError(
                f"requested rate of {rate_override} events/s exceeds the configured eps cap "
                f"of {configured} events/s; a per-run rate may lower this safety ceiling, "
                "not raise it"
            )
        return rate_override or configured

    def _describe_target(
        self, request: RunRequest | ScenarioRunRequest, send: bool
    ) -> tuple[str, str]:
        if send and request.collector is not None:
            return request.collector.endpoint(), request.collector.transport
        if request.to_file:
            return request.to_file, "file"
        return "dry-run", "none"

    def _scenario_note(self, composed: ComposedPlan) -> str | None:
        """Warm-up notes plus any stage truncation, so the scenario manifest records a cut
        stream exactly as run() does for a single technique (safety rule 5)."""

        notes = list(composed.warmup_notes)
        for stage in composed.stages:
            if stage.truncated:
                notes.append(
                    f"stage {stage.index} ({stage.technique_id}): event stream truncated at "
                    f"engine max_events={self.engine.max_events}"
                )
        return "; ".join(notes) or None

    def run_scenario(
        self,
        request: ScenarioRunRequest,
        scenario_catalog: ScenarioCatalog,
        on_progress: ProgressCallback | None = None,
        on_event: EventCallback | None = None,
    ) -> ScenarioRunResult:
        scenario = scenario_catalog.by_id(request.scenario_id)
        # Mirror run(): one id ties the manifest to the marked CEF lines. Without
        # it, scenario lines marked on a non-loopback send all carried the literal
        # "synthetic" and nothing tied a wire line back to the run that made it.
        run_id = new_run_id()

        want_send = not request.no_send
        if want_send and request.collector is None and request.to_file is None:
            raise RuntimeError(
                "fail-closed: sending requested but no collector is configured and no "
                "--to-file was given. Configure a collector or use --to-file/--no-send."
            )
        send = want_send and request.collector is not None

        self.reset()
        self.last_send_stats = None
        composed = compose(
            scenario,
            self.catalog.by_id,
            self.engine,
            request.seed,
            request.anchor_epoch or self.settings.anchor_epoch,
            self.entities,
            intensity_override=request.intensity_override,
            duration_s=parse_duration(request.duration) if request.duration else None,
            controls=request.controls,
        )
        target, transport = self._describe_target(request, send)
        eps_cap = self._effective_eps_cap(request.rate_override)
        pace = self._resolve_pace(request.pace, request.speed, sending=send)
        marker_on, marker_attestation = self._resolve_marker(send=send, collector=request.collector)
        notes = self._preflight_notes(
            composed.events, pace=pace, speed=request.speed, eps_cap=eps_cap, send=send
        )

        started_at = now_dubai_iso()
        advisory_text, coverage = build_advisory(scenario, composed, self.catalog)
        manifest = ScenarioManifest(
            replicant_version=__version__,
            run_id=run_id,
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            seed=request.seed,
            entities=composed.entities
            | {"victim": composed.victim, "adversary": composed.adversary},
            target=target,
            transport=transport,
            vendor=self.settings.vendor,
            accepted_as=self.accepted_as,
            total_event_count=0,
            planned_event_count=len(composed.events),
            stages=[
                ScenarioStageRecord(
                    index=s.index,
                    technique_id=s.technique_id,
                    label=s.label,
                    ndr_uc=s.ndr_uc,
                    intensity=s.intensity,
                    start_offset=s.start_offset,
                    event_count=s.event_count,
                    tactics=s.tactics,
                    techniques=s.techniques,
                    start_epoch=s.start_epoch,
                    end_epoch=s.end_epoch,
                    truncated=s.truncated,
                    aligned_days=s.aligned_days,
                )
                for s in composed.stages
            ],
            started_at=started_at,
            ended_at=None,
            anchor_epoch=composed.anchor_epoch,
            warmup_note=self._scenario_note(composed),
            coverage=coverage,
            marker_attestation=marker_attestation,
            pace=pace,
            speed=request.speed,
            duration=request.duration,
            controls=request.controls,
            negative_event_count=composed.negative_count,
            rate=eps_cap if send else None,
            send_stats=None,
            syslog_format=self.settings.syslog_format if send else None,
            syslog_timezone=self.settings.syslog_timezone if send else None,
            notes=notes,
            status="running",
            partial=bool(composed.events),
            updated_at=started_at,
            error=None,
        )
        # As in run(), this must succeed before any output side effect begins.
        manifest_path = write_scenario_manifest(manifest, self.settings.manifest_dir)
        checkpoint = _ManifestCheckpoint(
            manifest=manifest,
            path=manifest_path,
            count_field="total_event_count",
            planned_count=len(composed.events),
            last_write=time.monotonic(),
        )

        stopped = False
        failure: BaseException | None = None
        try:
            # F-08, same as run(): a scenario that reaches a collector holds the
            # host's single sending slot for the whole emit. Without this a
            # `scenario run` sent unlocked, so a concurrent `replicant run` found
            # the slot free and both streamed up to eps_cap at once, which is the
            # 2x the cap the lock exists to prevent. --no-send and file-only
            # scenarios never acquire it; a live send mirrored to a file does.
            with ExitStack() as guard:
                if send:
                    guard.enter_context(sending_lock())
                count, stopped = self._emit(
                    composed.events,
                    send=send,
                    collector=request.collector,
                    to_file=request.to_file,
                    eps_cap=eps_cap,
                    pace=pace,
                    speed=request.speed,
                    on_event=on_event,
                    on_progress=on_progress,
                    on_checkpoint=checkpoint.observe,
                    on_checkpoint_wait=checkpoint.flush_before_wait,
                    run_id=run_id,
                    mark=marker_on,
                )
                checkpoint.count = count
        except BaseException as exc:  # noqa: BLE001 - recorded, then re-raised unchanged
            failure = exc
        try:
            finalized = checkpoint.finalize(
                status=_run_status(failure, stopped),
                error=describe_error(failure) if failure is not None else None,
                send_stats=self.last_send_stats,
            )
        except BaseException as finalization_error:  # noqa: BLE001 - audit I/O can fail
            original = failure or finalization_error
            attach_run_record(
                original,
                checkpoint.manifest.model_dump(),
                str(manifest_path),
                checkpoint.count,
                durable_event_count=checkpoint.durable_count,
            )
            if failure is not None:
                failure.add_note(
                    "manifest finalization also failed: " + describe_error(finalization_error)
                )
                raise failure from finalization_error
            raise
        assert isinstance(finalized, ScenarioManifest)
        manifest = finalized
        count = checkpoint.count
        if failure is not None:
            attach_run_record(
                failure,
                manifest.model_dump(),
                str(manifest_path),
                count,
                durable_event_count=count,
            )
            raise failure
        advisory_path = write_advisory(advisory_text, manifest_path)
        return ScenarioRunResult(manifest, manifest_path, advisory_path, count, composed, stopped)
