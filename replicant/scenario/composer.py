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
"""Deterministic, I/O-free composition of a scenario into one merged event timeline.

Reuses ``ScenarioEngine.plan`` per stage against a scenario-scoped ``EntityModel``
whose through-line pools are pinned to one synthetic victim/adversary, so the same
actor threads across stages (the cross-stage correlation key). No engine change.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

import numpy as np

from replicant.config.settings import parse_duration
from replicant.core.models import EventRecord, Scenario, Technique
from replicant.entities.model import EntityModel
from replicant.scenario.engine import ScenarioEngine

_DAY_SECONDS = 86_400
# A stage that anchors to an internal window needs at most one day-shift to clear
# its intended start. The bound keeps the re-plan loop finite for any future timing builder.
_MAX_ALIGN_DAYS = 2


@dataclass
class StageResult:
    index: int
    technique_id: str
    label: str | None
    ndr_uc: str
    intensity: str
    start_offset: str
    event_count: int
    tactics: list[str]
    techniques: list[str]
    # What the stage actually produced, as opposed to what was asked for. Downstream
    # consumers (advisory, manifest) report these rather than assuming the stage
    # honoured its anchor.
    start_epoch: int | None = None
    end_epoch: int | None = None
    truncated: bool = False
    has_warmup: bool = False
    aligned_days: int = 0
    top_src: str | None = None
    top_src_count: int = 0
    top_dst: str | None = None
    top_dst_count: int = 0
    top_user: str | None = None
    top_user_count: int = 0
    # The address a VPN stage assigned to its sessions (REP-011's `tunnelip`).
    # Under pinning it is the victim, which is what joins a credential-keyed
    # stage to the host-keyed stages that follow it.
    top_tunnelip: str | None = None
    top_tunnelip_count: int = 0
    # Users that appear in this stage's positive VPN authentication events: the
    # targets of a failed login (`ssl-login-fail`) and the users that logged in
    # (`tunnel-up`). The advisory joins them across stages to measure whether a
    # sprayed user is the one that later logs in. Sorted for determinism.
    failed_users: tuple[str, ...] = ()
    success_users: tuple[str, ...] = ()
    # The lateral path this stage's positive traffic legs trace, host by host:
    # each leg's source is the previous leg's destination. Empty unless at least
    # two legs chain, so a scan or a fan-out (one source, many destinations) has
    # none. Read from the emitted events, never from the technique's parameters.
    path: tuple[str, ...] = ()
    # Count only selected benign rows, before merging the timelines.
    negative_count: int = 0


def _lateral_path(events: list[EventRecord]) -> tuple[str, ...]:
    """The chain of hosts the traffic legs trace in time order, or () if fewer
    than two legs chain. A leg is an event with both a source and a destination;
    it extends the path when its source is the path's current end and its
    destination is a host the path has not visited."""

    legs = sorted((e for e in events if e.src and e.dst), key=lambda e: e.eventtime)
    if not legs:
        return ()
    path = [str(legs[0].src), str(legs[0].dst)]
    for leg in legs[1:]:
        if leg.src == path[-1] and leg.dst not in path:
            path.append(str(leg.dst))
    return tuple(path) if len(path) >= 3 else ()


def _dominant(values: list[str]) -> tuple[str | None, int]:
    """Most common value and its count, or (None, 0). Ties break on value for determinism."""

    if not values:
        return None, 0
    counts = Counter(values)
    top = max(sorted(counts), key=lambda value: counts[value])
    return top, counts[top]


@dataclass
class ComposedPlan:
    scenario_id: str
    seed: int
    anchor_epoch: int
    events: list[EventRecord]
    stages: list[StageResult]
    entities: dict[str, Any]
    victim: str
    adversary: str
    total_count: int = 0
    warmup_notes: list[str] = field(default_factory=list)
    #: Which streams the events hold; see ScenarioRunRequest.controls.
    controls: str = "positive"
    #: Benign foil events on the composed timeline. Stage statistics never count them.
    negative_count: int = 0
    #: Optional local provenance, parallel to events. Never part of EventRecord or CEF.
    stage_indices: list[int] | None = field(default=None, repr=False)


def _pin_entities(base: EntityModel, seed: int) -> tuple[EntityModel, str, str]:
    """Pick one victim + one adversary from the already-synthetic pools, deterministically,
    and narrow the through-line pools to them. Values come from validated pools, so the
    narrowed model stays synthetic."""
    rng = np.random.default_rng(seed)
    victim = str(rng.choice(base.internal_hosts))
    adversary = str(rng.choice(base.adversary_external))
    # adversary_network keeps the whole pool so a stage's foil or history can still
    # draw a second address from the adversary's network; only the through-line is
    # narrowed (2026-11 review, the pinned-run pool split).
    pinned = replace(
        base,
        internal_hosts=[victim],
        adversary_external=[adversary],
        adversary_network=list(base.adversary_external),
        internal_network=list(base.internal_hosts),
    )
    return pinned, victim, adversary


def _compose_pass(
    scenario: Scenario,
    technique_by_id: Callable[[str], Technique],
    engine: ScenarioEngine,
    seed: int,
    anchor_epoch: int,
    base_entities: EntityModel,
    intensity_override: str | None = None,
    offset_scale: float = 1.0,
    stage_durations: list[int] | None = None,
    controls: str = "positive",
    *,
    track_stages: bool = False,
) -> ComposedPlan:
    """One composition. ``offset_scale`` and ``stage_durations`` are both identity
    by default, so the untimed path is exactly what it was."""

    pinned, victim, adversary = _pin_entities(base_entities, seed)
    children = np.random.SeedSequence(seed).spawn(len(scenario.stages))
    tagged: list[tuple[int, int, EventRecord]] = []  # (eventtime, stage_index, event)
    stages: list[StageResult] = []
    warmups: list[str] = []
    negative_count = 0
    # Every stage's lateral path, from its whole positive stream whichever
    # streams are emitted: a foils-only run still has to hand the same host on.
    paths: list[tuple[str, ...]] = []
    for i, stage in enumerate(scenario.stages):
        technique = technique_by_id(stage.technique_id)
        stage_seed = int(children[i].generate_state(1)[0])
        stage_anchor = anchor_epoch + int(parse_duration(stage.start_offset) * offset_scale)
        intensity = intensity_override or stage.intensity
        stage_duration = stage_durations[i] if stage_durations else None
        stage_entities = pinned
        if stage.source_host == "previous-path-end":
            handed = next((path for path in reversed(paths) if path), None)
            if handed is None:
                raise ValueError(
                    f"{scenario.id} stage {i} ({stage.technique_id}) takes its host from the "
                    "previous lateral path, and no earlier stage emitted one"
                )
            stage_entities = replace(pinned, internal_hosts=[handed[-1]])
        plan = engine.plan(
            technique,
            intensity,
            stage_entities,
            stage_seed,
            duration_override_s=stage_duration,
            anchor_epoch=stage_anchor,
            param_overrides=stage.param_overrides or None,
        )
        # A technique that anchors to an internal window could otherwise emit before the stage
        # it is supposed to follow. Shift the anchor forward whole days and re-plan with the
        # same seed: only the window moves, every other draw is identical, so the composition
        # stays deterministic. Since 2026-09-26 REP-005 itself places its 00:00-06:00 window
        # at or after its anchor, so for REP-005 this loop is a guard that no longer fires;
        # it stays for any future builder pinned to an absolute window.
        aligned_days = 0
        if stage.align == "next-off-hours":
            while (
                aligned_days < _MAX_ALIGN_DAYS
                and plan.events
                and min(event.eventtime for event in plan.events) < stage_anchor
            ):
                aligned_days += 1
                plan = engine.plan(
                    technique,
                    intensity,
                    stage_entities,
                    stage_seed,
                    duration_override_s=stage_duration,
                    anchor_epoch=stage_anchor + aligned_days * _DAY_SECONDS,
                    param_overrides=stage.param_overrides or None,
                )
        # A scenario is a curated attack chain, so by default only the positive
        # stream reaches the composed wire, which is what every scenario run did
        # before 2026-10-07. `--controls both` composes each stage's benign foil
        # onto the same timeline, because a chain emitted without its look-alikes
        # lets any correlation rule score perfectly (the catalog header's own
        # argument). Stage statistics and the advisory describe the positive
        # stream that is emitted, whichever streams are, so a foil never inflates
        # a stage's count or its dominant entities, and a foils-only run reports
        # zero attack events per stage rather than a count that is not on the wire.
        wanted = {"both": ("positive", "negative"), "negative": ("negative",)}.get(
            controls, ("positive",)
        )
        paths.append(_lateral_path([e for e in plan.events if e.control == "positive"]))
        emitted = [event for event in plan.events if event.control in wanted]
        stage_events = [event for event in emitted if event.control == "positive"]
        negative_count += len(emitted) - len(stage_events)
        for event in emitted:
            tagged.append((event.eventtime, i, event))
        if plan.warmup_note:
            warmups.append(f"stage {i} ({stage.technique_id}): {plan.warmup_note}")
        times = [event.eventtime for event in stage_events]
        top_src, top_src_count = _dominant([e.src for e in stage_events if e.src])
        top_dst, top_dst_count = _dominant([e.dst for e in stage_events if e.dst])
        top_user, top_user_count = _dominant([e.duser for e in stage_events if e.duser])
        top_tunnelip, top_tunnelip_count = _dominant(
            [e.extra["tunnelip"] for e in stage_events if "tunnelip" in e.extra]
        )
        failed_users = tuple(
            sorted({e.duser for e in stage_events if e.action == "ssl-login-fail" and e.duser})
        )
        success_users = tuple(
            sorted({e.duser for e in stage_events if e.action == "tunnel-up" and e.duser})
        )
        stages.append(
            StageResult(
                index=i,
                technique_id=stage.technique_id,
                label=stage.label,
                ndr_uc=technique.ndr_uc,
                intensity=intensity,
                start_offset=stage.start_offset,
                event_count=len(stage_events),
                negative_count=len(emitted) - len(stage_events),
                tactics=list(technique.attack.tactics),
                techniques=list(technique.attack.techniques),
                start_epoch=min(times) if times else None,
                end_epoch=max(times) if times else None,
                truncated=plan.truncated,
                has_warmup=plan.warmup_note is not None,
                aligned_days=aligned_days,
                top_src=top_src,
                top_src_count=top_src_count,
                top_dst=top_dst,
                top_dst_count=top_dst_count,
                top_user=top_user,
                top_user_count=top_user_count,
                top_tunnelip=top_tunnelip,
                top_tunnelip_count=top_tunnelip_count,
                failed_users=failed_users,
                success_users=success_users,
                path=_lateral_path(stage_events),
            )
        )
    tagged.sort(key=lambda item: (item[0], item[1]))
    events = [item[2] for item in tagged]
    return ComposedPlan(
        scenario_id=scenario.id,
        seed=seed,
        anchor_epoch=anchor_epoch,
        events=events,
        stages=stages,
        entities=pinned.summary(),
        victim=victim,
        adversary=adversary,
        total_count=len(events),
        warmup_notes=warmups,
        controls=controls,
        negative_count=negative_count,
        stage_indices=[item[1] for item in tagged] if track_stages else None,
    )


def _composed_span(composed: ComposedPlan) -> int:
    times = [event.eventtime for event in composed.events]
    return (max(times) - min(times)) if times else 0


def compose(
    scenario: Scenario,
    technique_by_id: Callable[[str], Technique],
    engine: ScenarioEngine,
    seed: int,
    anchor_epoch: int,
    base_entities: EntityModel,
    intensity_override: str | None = None,
    duration_s: int | None = None,
    controls: str = "positive",
    *,
    track_stages: bool = False,
) -> ComposedPlan:
    """Compose a scenario, optionally scaled to run for ``duration_s``.

    ``controls`` selects the streams each stage contributes (positive, the attack
    alone and the default; both; or negative, the foils alone).

    With ``track_stages`` each sorted event retains a separate zero-based
    stage index for local analysis, including overlapping benign windows.

    Without a duration this is one pass and behaves exactly as it always did.

    With one it is two, because the scale factor cannot be known until the
    natural chain has been built: stage spans come from each technique's own
    preset, not from the catalog. The second pass moves every stage offset by the
    same factor and plans each stage for a proportionally shorter window, so the
    chain keeps its order and its relative spacing while each technique inside it
    keeps its own characteristic interval and simply emits fewer events.

    That is the difference between this and ``--speed``. Speed keeps the event
    count and divides every interval, which fast-forwards a beacon into something
    that no longer beacons at its own cadence. Duration keeps the intervals and
    reduces the count, which is a shorter but genuine window of the same
    behaviour, and is the only one of the two a detection can be pointed at.

    A stage pinned to an absolute window answers to the clock rather than to the
    scenario. REP-005 is off-hours bulk transfer and lands in the next 00:00-06:00
    window at or after its stage anchor, so a request shorter than the gap to that
    window cannot be met. The overrun is recorded in the notes rather than
    silently returned.
    """

    natural = _compose_pass(
        scenario,
        technique_by_id,
        engine,
        seed,
        anchor_epoch,
        base_entities,
        intensity_override,
        controls=controls,
        track_stages=track_stages,
    )
    if duration_s is None:
        return natural

    natural_span = _composed_span(natural)
    if natural_span <= 0:
        return natural

    scale = duration_s / natural_span
    # Each stage planned for its own share of the target. Floored at a second so
    # a heavily compressed chain cannot ask a technique for a zero-length window
    # and get an empty stage, which would drop a step out of the kill chain.
    stage_durations = [
        (
            max(1, int((stage.end_epoch - stage.start_epoch) * scale))
            if stage.start_epoch is not None and stage.end_epoch is not None
            else 1
        )
        for stage in natural.stages
    ]
    scaled = _compose_pass(
        scenario,
        technique_by_id,
        engine,
        seed,
        anchor_epoch,
        base_entities,
        intensity_override,
        offset_scale=scale,
        stage_durations=stage_durations,
        controls=controls,
        track_stages=track_stages,
    )

    actual = _composed_span(scaled)
    if actual > duration_s * 1.15:
        # Keyed on the declared alignment, not on aligned_days: REP-005 now finds
        # its own next off-hours window, so it is pinned without being shifted.
        pinned_stages = [
            result.technique_id
            for result, stage in zip(scaled.stages, scenario.stages, strict=True)
            if result.aligned_days or stage.align != "anchor"
        ]
        scaled.warmup_notes.append(
            f"requested duration {duration_s}s, composed {actual}s: "
            + (
                f"stage(s) {', '.join(pinned_stages)} pin to an absolute window (the next "
                "one at or after the stage anchor), which the scenario timeline cannot "
                "scale away"
                if pinned_stages
                else "the chain could not be compressed further"
            )
        )
    return scaled
