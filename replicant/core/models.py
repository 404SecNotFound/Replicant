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
"""Pydantic v2 models for Replicant.

These types are vendor-neutral. FortiGate-specific knowledge lives in
``replicant.profiles.fortigate``; the only concession here is that ``EventRecord``
carries an ``extra`` bag of already-stringified semantic values that a vendor
profile lays out into its own field order.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

from replicant.core.pacing import MAX_SPEED, SPEED_WITHOUT_PLAN, Pace
from replicant.resources import SCENARIO_CATALOG

Intensity = Literal["low", "medium", "high"]
Transport = Literal["udp", "tcp", "tls"]
#: Does a green result exercise the shipped production rule, or only its parser?
Transferability = Literal["transfers", "parser-only"]
#: Lifecycle of a run manifest. ``running`` is the durable write-ahead record,
#: ``stopped`` is the kill switch, and ``error`` is a raised failure. Keeping
#: ``error`` rather than renaming it to ``failed`` preserves compatibility with
#: existing manifests and API consumers.
RunStatus = Literal["running", "done", "stopped", "error"]

# An empty host has special meaning to ``getaddrinfo`` on common platforms: it
# resolves to the local machine. Treating an empty form field as a configured
# collector would therefore turn a value that names no destination into a real
# socket peer, violating the fail-closed boundary. Whitespace inside a host is
# never meaningful to the resolver; surrounding whitespace is harmlessly
# normalised for config files and interactive input.
CollectorHost = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, pattern=r"^\S+$"),
]


class CefHeader(BaseModel):
    """The seven CEF header fields (the eighth section is the extension)."""

    version: int = 0
    device_vendor: str
    device_product: str
    device_version: str
    signature_id: str
    name: str
    # CEF permits either a 0-10 integer (FortiGate, PAN-OS) or a severity string
    # such as Unknown/Low/Medium/High/Very-High (Check Point Log Exporter).
    severity: int | str


class EventRecord(BaseModel):
    """A single vendor-neutral event before serialization.

    Common network fields are typed. Everything template-specific (service, app,
    qname, attack, tunnel fields, msg, ...) rides in ``extra`` as pre-stringified
    values so the model stays vendor-neutral while a profile controls field order.
    """

    log_type: str
    subtype: str
    action: str
    level: str
    eventtime: int

    #: Which stream this event belongs to. ``positive`` is the technique's own
    #: pattern; ``negative`` is a benign foil the technique emits so a detection
    #: has something it must NOT alert on. Before this, foils were appended into
    #: the same list with nothing to tell them apart, so a foil could not be
    #: emitted alone and, after ingestion, could not be told from the attack.
    #: Not rendered into CEF, so the wire format and the golden lines are
    #: unchanged; it exists to be filtered on (--controls) and audited.
    control: Literal["positive", "negative"] = "positive"

    src: str | None = None
    spt: int | None = None
    dst: str | None = None
    dpt: int | None = None
    proto: int | None = None

    session_id: int | None = None
    out_bytes: int | None = None
    in_bytes: int | None = None
    duser: str | None = None

    extra: dict[str, str] = Field(default_factory=dict)


class AttackMapping(BaseModel):
    tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)


class FortigateBinding(BaseModel):
    log_type: str
    subtype: str
    signature_id: str
    action: str | None = None


class EventFamily(BaseModel):
    """One additional vendor-neutral family emitted by a mixed plan."""

    log_type: str
    subtype: str


class Technique(BaseModel):
    """One catalog entry. Drives the menu, the CLI ``list``, and the engine."""

    id: str
    name: str
    ndr_rule: str
    ndr_uc: str
    #: What running this technique is meant to establish, in one sentence.
    #:
    #: The catalog described *what a technique emits* in detail and never said
    #: *what it is for*. The UI filled the gap with a template ("emits synthetic
    #: X telemetry that exercises Y"), which is true of every entry and
    #: therefore tells an operator nothing about which one to pick. Every entry
    #: states its own objective, and a parametrized test asserts none is missing.
    objective: str = ""
    #: Reviewed phrases for local catalog search, not evidence of detection coverage.
    search_aliases: list[str] = Field(default_factory=list)
    attack: AttackMapping = Field(default_factory=AttackMapping)
    fortigate: FortigateBinding
    #: Families beyond the primary dispatch/binding above. Most plans emit one
    #: family; mixed plans must name the others so a singular native identifier
    #: cannot be mistaken for an exhaustive description of their telemetry.
    additional_log_families: list[EventFamily] = Field(default_factory=list)
    cef_fields_held: list[str] = Field(default_factory=list)
    cef_fields_varied: list[str] = Field(default_factory=list)
    params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    distributions: dict[str, Any] = Field(default_factory=dict)
    benign_baseline: str | None = None
    #: Whether the builder emits a labelled, isolable benign foil, i.e. whether
    #: ``--controls negative`` yields this technique's benign traffic on its own.
    #: ``benign_baseline`` above is prose describing production normality and is
    #: present on every catalog entry; it does NOT mean the plan contains a foil. This does,
    #: and a parametrized test asserts it matches what the builder actually
    #: produces (safety against a foil that is documented but never generated).
    emits_foil: bool = False
    #: Whether a green result exercises the SHIPPED production detection this
    #: technique names, or only its parser. "transfers" (default) means no known
    #: field-level gap between what the emitted telemetry carries and what the
    #: production rule keys on; it is still subject to the overall
    #: delivery-unverified gate (docs/roadmap-2026-09.md). "parser-only" means even
    #: perfect delivery would exercise the parse/threshold path but not the real
    #: rule, because the synthetic entities cannot legitimately carry what it keys
    #: on (real GeoIP/ASN enrichment, WHOIS registration age, a resolvable TLD).
    #: Roadmap 2026-09 item 5: coverage honesty at catalog granularity.
    transferability: Transferability = "transfers"
    #: Why a technique is parser-only, or a disclosed transferability limit on one
    #: that otherwise transfers (e.g. the integer-second eventtime ceiling).
    #: Required when transferability is "parser-only": a parser-only claim with no
    #: stated reason tells an engineer nothing.
    transferability_note: str | None = None
    references: list[str] = Field(default_factory=list)
    safety_notes: str | None = None

    @field_validator("search_aliases")
    @classmethod
    def _valid_search_aliases(cls, aliases: list[str]) -> list[str]:
        normalized = [" ".join(alias.split()) for alias in aliases]
        if any(not alias for alias in normalized):
            raise ValueError("search_aliases must not contain blank phrases")
        keys = [alias.casefold() for alias in normalized]
        if len(keys) != len(set(keys)):
            raise ValueError("search_aliases must be unique ignoring case and whitespace")
        return normalized

    @model_validator(mode="after")
    def _parser_only_needs_a_reason(self) -> Technique:
        if self.transferability == "parser-only" and not (self.transferability_note or "").strip():
            raise ValueError(
                f"{self.id}: transferability 'parser-only' requires a transferability_note "
                "stating what the shipped rule keys on that the synthetic data cannot carry"
            )
        families = [
            (self.fortigate.log_type, self.fortigate.subtype),
            *((family.log_type, family.subtype) for family in self.additional_log_families),
        ]
        if len(families) != len(set(families)):
            raise ValueError(f"{self.id}: logical event families must be unique")
        return self

    def logical_families(self) -> list[tuple[str, str]]:
        """Return the primary family followed by every declared mixed-plan family."""

        return [
            (self.fortigate.log_type, self.fortigate.subtype),
            *((family.log_type, family.subtype) for family in self.additional_log_families),
        ]

    def preset(self, intensity: Intensity) -> dict[str, Any]:
        if intensity not in self.params:
            raise KeyError(f"technique {self.id} has no '{intensity}' intensity preset")
        return dict(self.params[intensity])


class Catalog(BaseModel):
    version: str
    vendor_profile: str
    timezone: str
    default_entities_ref: str | None = None
    techniques: list[Technique]

    @field_validator("techniques")
    @classmethod
    def _unique_uc(cls, techniques: list[Technique]) -> list[Technique]:
        seen_ids: set[str] = set()
        seen_uc: set[str] = set()
        for tech in techniques:
            if tech.id in seen_ids:
                raise ValueError(f"duplicate technique id: {tech.id}")
            if tech.ndr_uc in seen_uc:
                raise ValueError(f"duplicate ndr_uc: {tech.ndr_uc}")
            seen_ids.add(tech.id)
            seen_uc.add(tech.ndr_uc)
        return techniques

    def by_id(self, technique_id: str) -> Technique:
        for tech in self.techniques:
            if tech.id == technique_id:
                return tech
        raise KeyError(f"unknown technique id: {technique_id}")


class CollectorProfile(BaseModel):
    """A saved or ad-hoc syslog collector target. The only permitted socket peer."""

    name: str = "default"
    host: CollectorHost
    port: int = Field(default=514, ge=1, le=65535)
    transport: Transport = "udp"
    facility: int = Field(default=23, ge=0, le=23)  # syslog facility 0..23, 23=local7
    app_name: str | None = None
    tls_verify: bool = True  # verify the collector certificate (transport="tls")
    tls_cafile: str | None = None  # path to a CA bundle for a private/lab collector CA

    def endpoint(self) -> str:
        return f"{self.host}:{self.port}/{self.transport}"


class Entity(BaseModel):
    """A synthetic actor in the generated world (host, external IP, user, ...)."""

    kind: str
    value: str
    country: str | None = None


def validate_duration(value: str | None) -> str | None:
    """Reject a malformed ``--duration`` at the model boundary.

    ``parse_duration`` lives in ``config.settings``, which imports this module,
    so it is imported lazily here to avoid the cycle. Validating on the request
    model rather than in each caller means the CLI, the Rich menu and the web
    form all reject ``30min`` or ``banana`` the same way: pydantic turns the
    ``ValueError`` into a ``ValidationError`` the entry points already render as
    a clean operator error, instead of the raw traceback that used to reach
    stderr and, in the menu, tear down the whole interactive session.
    """

    if value is None:
        return value
    from replicant.config.settings import parse_duration

    seconds = parse_duration(value)  # raises ValueError on anything unparseable
    if seconds <= 0:
        raise ValueError(f"duration must be greater than zero: {value!r}")
    return value


class RunRequest(BaseModel):
    technique_id: str
    intensity: Intensity = "medium"
    # numpy's SeedSequence rejects negative integers. Validate at the shared
    # model boundary so CLI, menu, web and Python callers get a clean refusal
    # instead of a traceback or HTTP 500 from the planner.
    seed: int = Field(default=1337, ge=0)
    duration: str | None = None
    to_file: str | None = None
    no_send: bool = False
    # Which control streams to emit. "both" is the technique as designed (attack
    # plus its benign foil); "positive" is the attack alone; "negative" is the
    # foil alone, which is how a detection's false-positive rate gets measured
    # against the exact traffic the technique says it must not fire on. A
    # technique with no foil (emits_foil is false) yields nothing under
    # "negative"; the orchestrator surfaces that rather than sending an empty run.
    controls: Literal["both", "positive", "negative"] = "both"
    # A per-run slowdown. It must be positive here; the orchestrator also rejects
    # values above Settings.eps_cap so an override can never raise the safety ceiling.
    rate_override: int | None = Field(default=None, gt=0)
    collector: CollectorProfile | None = None
    anchor_epoch: int | None = None
    param_overrides: dict[str, Any] = Field(default_factory=dict)
    # How the plan's own timeline reaches the wire. None resolves by destination
    # (plan to a collector, burst to a file) in replicant.core.pacing.resolve_pace,
    # so an operator who does not know the option exists still gets a stream rather
    # than a snapshot.
    pace: Pace | None = None
    # Compresses the plan's timeline, event times included. 1.0 is untouched.
    speed: float = Field(default=1.0, gt=0, le=MAX_SPEED)

    _check_duration = field_validator("duration")(validate_duration)

    @model_validator(mode="after")
    def _speed_needs_a_timeline(self) -> RunRequest:
        if self.pace == "burst" and self.speed != 1.0:
            raise ValueError(SPEED_WITHOUT_PLAN)
        return self


class RunManifest(BaseModel):
    """Audit record written for every run (safety rule 5, blueprint s4)."""

    replicant_version: str
    #: Stable per-run identifier, e.g. ``RUN-20260831T142212Z-a3f9c1``. The only
    #: thing that ties a manifest, its telemetry and (when --mark-run is on) the
    #: emitted CEF lines back to one another. Defaulted so manifests written before
    #: this field existed still load; every run made since produces a real one.
    run_id: str = ""
    technique_id: str
    technique_name: str
    ndr_uc: str
    intensity: str
    seed: int
    params: dict[str, Any]
    entities: dict[str, Any]
    target: str
    transport: str
    accepted_as: str | None = None
    event_count: int
    #: Number of events the completed plan intended to emit. Added separately
    #: from ``event_count`` so a write-ahead or interrupted manifest can say how
    #: much work remained. ``None`` keeps older manifests loadable.
    planned_event_count: int | None = None
    # Legacy runs don't establish the chosen stream, even when the count looks familiar.
    controls: Literal["both", "positive", "negative"] | None = None
    planned_control_counts: dict[str, int] | None = None
    emitted_control_counts: dict[str, int] | None = None
    started_at: str
    #: Absent on the initial ``running`` record. A final atomic replacement sets
    #: it on every handled completion, stop, or error path.
    ended_at: str | None = None
    anchor_epoch: int
    warmup_note: str | None = None
    # How the events were delivered. Two runs of the same seed and technique can
    # now put very different shapes on the wire, so the shape is part of the audit
    # record (safety rule 5). Defaulted, so manifests written before this existed
    # still load: they were all burst.
    pace: str = "burst"
    speed: float = 1.0
    # How the run ended. A manifest is written on every exit path, including the
    # ones that raise, so a short manifest and a failed one have to be
    # distinguishable: without this a run that died after two events looks
    # exactly like a run that was only ever meant to emit two.
    # Which vendor dialect rendered these events. ScenarioManifest has always
    # recorded it; RunManifest did not, so a manifest could not answer "which
    # profile produced this?" without re-reading the settings that made it.
    vendor: str = ""
    #: The --duration the operator asked for, verbatim, or None for the default.
    duration: str | None = None
    #: The events-per-second ceiling actually in force for this run.
    rate: int | None = None
    #: What the socket really did: sends, bytes, errors, oversize. None when the
    #: run had no collector. `event_count` counts events rendered; this counts
    #: datagrams handed to the kernel, and the two differing is the interesting
    #: case rather than an inconsistency.
    send_stats: dict[str, int] | None = None
    #: One-line attestation of the synthetic-marker decision for this run: whether
    #: the ReplicantSynthetic tag was stamped and why (destination-conditional
    #: default, --mark-synthetic, or --no-marker override). Defaulted so manifests
    #: written before this field existed still load. See Orchestrator._resolve_marker.
    marker_attestation: str = ""
    #: Syslog envelope actually used on the wire (rfc3164 or rfc5424), or None
    #: when the run had no collector. Defaulted so older manifests still load.
    syslog_format: str | None = None
    #: Zone of the syslog header timestamp (utc or local), or None when the run
    #: had no collector. RFC 3164 has no field for it, so the manifest is the
    #: only place a reader can find out which zone the header meant.
    syslog_timezone: str | None = None
    #: Preflight warnings recorded for audit, e.g. a burst send that delivers
    #: events stamped in their own future. Empty when there were none.
    notes: list[str] = Field(default_factory=list)
    status: RunStatus = "done"
    #: True when fewer events than planned are durably accounted for. An initial
    #: non-empty ``running`` record is therefore partial even at zero: a crash
    #: before its first periodic checkpoint must not resemble a completed run.
    partial: bool = False
    #: Wall-clock time of the last durable manifest replacement. Optional for
    #: backward compatibility with manifests written before write-ahead support.
    updated_at: str | None = None
    #: Bounded description of the failure, or None. Type and message only, never
    #: a traceback: this is an operator record, not a debugger.
    error: str | None = None


def describe_error(exc: BaseException, limit: int = 300) -> str:
    """One bounded line naming a failure, for the manifest."""

    text = str(exc).strip() or exc.__class__.__name__
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return f"{exc.__class__.__name__}: {text}"


def load_catalog(path: str | Path) -> Catalog:
    """Load and validate the technique catalog YAML into a :class:`Catalog`."""

    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Catalog.model_validate(raw)


SCENARIO_CATALOG_PATH = SCENARIO_CATALOG


class ScenarioStage(BaseModel):
    """One stage of a scenario: a reference to an existing technique + timing."""

    technique_id: str
    label: str | None = None
    intensity: Intensity = "medium"
    start_offset: str = "0s"  # start time relative to the scenario anchor (parse_duration)
    param_overrides: dict[str, Any] = Field(default_factory=dict)
    # Techniques pinned to an absolute window. REP-005 now places itself in the next
    # 00:00-06:00 window at or after its anchor (2026-09-26), so for it this is a guard that
    # does not fire; the value also marks the stage as pinned for the duration-overrun note.
    # Opt-in, because a warm-up baseline (REP-008) legitimately precedes its anchor.
    align: Literal["anchor", "next-off-hours"] = "anchor"
    # Which workstation the stage's host-keyed builder is pinned to. "victim" is
    # the scenario's pinned victim. "previous-path-end" is the last host of the
    # most recent earlier stage that emitted a lateral path (REP-018), so the
    # stage after lateral movement acts from the host the path ended on rather
    # than from the host it started on. Composing fails if no earlier stage
    # emitted a path.
    source_host: Literal["victim", "previous-path-end"] = "victim"


class Scenario(BaseModel):
    id: str
    name: str
    description: str
    stages: list[ScenarioStage] = Field(min_length=1)
    kill_chain: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    safety_notes: str | None = None


class ScenarioCatalog(BaseModel):
    version: str
    scenarios: list[Scenario]

    @field_validator("scenarios")
    @classmethod
    def _unique_ids(cls, scenarios: list[Scenario]) -> list[Scenario]:
        seen: set[str] = set()
        for scenario in scenarios:
            if scenario.id in seen:
                raise ValueError(f"duplicate scenario id: {scenario.id}")
            seen.add(scenario.id)
        return scenarios

    def by_id(self, scenario_id: str) -> Scenario:
        for scenario in self.scenarios:
            if scenario.id == scenario_id:
                return scenario
        raise KeyError(f"unknown scenario id: {scenario_id}")


def load_scenario_catalog(path: str | Path, technique_catalog: Catalog) -> ScenarioCatalog:
    """Load the scenario catalog and validate every stage reference against the techniques."""

    # Imported lazily because settings imports request models from this module.
    # Catalog loading happens only after both modules have initialized.
    from replicant.config.settings import parse_duration

    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    catalog = ScenarioCatalog.model_validate(raw)
    known = {technique.id: technique for technique in technique_catalog.techniques}
    for scenario in catalog.scenarios:
        for stage in scenario.stages:
            if stage.technique_id not in known:
                raise ValueError(
                    f"scenario {scenario.id} references unknown technique {stage.technique_id}"
                )
            try:
                parse_duration(stage.start_offset)
            except ValueError as exc:
                raise ValueError(
                    f"scenario {scenario.id} has invalid start_offset "
                    f"{stage.start_offset!r} for {stage.technique_id}"
                ) from exc
            preset = known[stage.technique_id].params[stage.intensity]
            unknown_overrides = set(stage.param_overrides) - set(preset)
            if unknown_overrides:
                names = ", ".join(sorted(unknown_overrides))
                raise ValueError(
                    f"scenario {scenario.id} has unknown parameter override(s) "
                    f"for {stage.technique_id}: {names}"
                )
    return catalog


class ScenarioRunRequest(BaseModel):
    scenario_id: str
    seed: int = Field(default=1337, ge=0)
    intensity_override: Intensity | None = None
    # How long the whole chain should take. Scales stage offsets and each stage's
    # own window, so the chain keeps its order and every technique in it keeps
    # its characteristic interval. Unrelated to `speed`, which divides intervals
    # instead of reducing counts.
    duration: str | None = None
    to_file: str | None = None
    no_send: bool = False
    # Positive when present and constrained by Settings.eps_cap in the orchestrator.
    rate_override: int | None = Field(default=None, gt=0)
    collector: CollectorProfile | None = None
    anchor_epoch: int | None = None
    # Same rules as RunRequest: a scenario is a longer timeline, so pacing matters
    # more there, not less.
    pace: Pace | None = None
    speed: float = Field(default=1.0, gt=0, le=MAX_SPEED)
    #: Which streams each stage contributes. The default is the attack alone,
    #: which is what every scenario run emitted before 2026-10-07 and what the
    #: advisory's counts describe. ``both`` composes each foil-emitting stage's
    #: benign foil onto the same timeline, so a correlation rule is scored
    #: against look-alike traffic as well as the chain; ``negative`` is the
    #: foils alone. Stage event_count and tactic coverage describe positives.
    #: The advisory reports planned benign counts separately.
    controls: Literal["both", "positive", "negative"] = "positive"

    _check_duration = field_validator("duration")(validate_duration)

    @model_validator(mode="after")
    def _speed_needs_a_timeline(self) -> ScenarioRunRequest:
        if self.pace == "burst" and self.speed != 1.0:
            raise ValueError(SPEED_WITHOUT_PLAN)
        return self


class ScenarioStageRecord(BaseModel):
    index: int
    technique_id: str
    label: str | None
    ndr_uc: str
    intensity: str
    start_offset: str
    event_count: int
    tactics: list[str]
    techniques: list[str]
    # The window of the stage's planned positive records. A stopped run
    # can end before the stage, and benign rows can fall outside the window.
    start_epoch: int | None = None
    end_epoch: int | None = None
    truncated: bool = False
    aligned_days: int = 0


class ScenarioManifest(BaseModel):
    """Audit record for a scenario run (safety rule 5)."""

    replicant_version: str
    #: Stable per-run id, as RunManifest.run_id, so a marked scenario CEF line
    #: (flexString1) traces back to this manifest. Defaulted so older scenario
    #: manifests still load.
    run_id: str = ""
    scenario_id: str
    scenario_name: str
    seed: int
    entities: dict[str, Any]
    target: str
    transport: str
    vendor: str
    accepted_as: str | None = None
    total_event_count: int
    #: Scenario equivalent of RunManifest.planned_event_count.
    planned_event_count: int | None = None
    stages: list[ScenarioStageRecord]
    started_at: str
    ended_at: str | None = None
    anchor_epoch: int
    warmup_note: str | None = None
    coverage: dict[str, Any] = Field(default_factory=dict)
    #: See RunManifest.marker_attestation: the synthetic-marker decision for this
    #: scenario run, recorded so the marking is auditable after the fact.
    marker_attestation: str = ""
    # See RunManifest: the delivered shape is part of the audit record.
    pace: str = "burst"
    speed: float = 1.0
    # The window the chain was asked to cover. Two runs of the same scenario and
    # seed can now span very different amounts of time (safety rule 5).
    duration: str | None = None
    #: See ScenarioRunRequest.controls. Defaulted so older manifests, which were
    #: always attack-only, still load and say so.
    controls: str = "positive"
    #: Benign foil events composed onto the timeline (zero unless controls is
    #: ``both`` or ``negative``). They are in planned_event_count and not in any
    #: stage's event_count.
    negative_event_count: int = 0
    #: Collector events-per-second ceiling actually in force. None for file-only
    #: and dry runs, where the emitter rate limiter is not applied.
    rate: int | None = None
    #: See RunManifest.send_stats. None for a scenario with no collector.
    send_stats: dict[str, int] | None = None
    #: See RunManifest.syslog_format / syslog_timezone / notes.
    syslog_format: str | None = None
    syslog_timezone: str | None = None
    notes: list[str] = Field(default_factory=list)
    # See RunManifest: written on every exit path, so it has to say which one.
    status: RunStatus = "done"
    partial: bool = False
    updated_at: str | None = None
    error: str | None = None
