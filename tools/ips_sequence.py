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
"""Measure the shortest ordered REP-022 sequence on locally parsed CEF records."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from itertools import pairwise, product
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import _IPS_STAGES
from replicant.validation.evaluator import _value
from replicant.validation.relationships import alert_order
from replicant.validation.sources.file import event_epoch, parse_cef_line
from tools.value_review import _SEVERITY, _matches

_DIRECTION = {"fortigate": "FTNTFGTdirection", "paloalto": "cn2", "checkpoint": "deviceDirection"}
_FIELDS = ("src", "dst", "rt", "FTNTFGTattackid", "FTNTFGTattack", "FTNTFGTseverity")
Pair = tuple[str, str]
Hit = tuple[int, int]  # epoch seconds and zero-based stage
LocatedHit = tuple[int, int, int]  # plus one-based CEF line


def shortest_span(hits: list[Hit], stages: int) -> int | None:
    """Shortest strictly increasing subsequence covering stages 0 through stages - 1."""
    match = _shortest([(t, s, i) for i, (t, s) in enumerate(hits, 1)], stages)
    return match[0] if match else None


def _shortest(
    hits: list[LocatedHit], stages: int, max_gap: int | None = None
) -> tuple[int, tuple[int, ...]] | None:
    """Retain one source line per stage to explain a limiting span."""
    # Keep the latest feasible start for each prefix. Higher stages go
    # first on ties so simultaneous hits cannot advance the sequence.
    # For a bounded gap, refresh equal-start prefixes when they end later.
    # Feasible starts per stage never decrease as we advance through time.
    # A later end with an equal or later start dominates for all future hits.
    starts: dict[int, tuple[int, int, tuple[int, ...]]] = {}
    prefix: tuple[int, ...]
    best = None
    for when, stage, line in sorted(hits, key=lambda hit: (hit[0], -hit[1], hit[2])):
        if stage == 0:
            start, prefix = when, ()
        elif stage - 1 in starts:
            start, end, prefix = starts[stage - 1]
            if max_gap is not None and when - end > max_gap:
                continue
        else:
            continue
        chain = (*prefix, line)
        prior = starts.get(stage)
        if (
            prior is None
            or start > prior[0]
            or (max_gap is not None and start == prior[0] and when > prior[1])
        ):
            starts[stage] = (start, when, chain)
        if stage == stages - 1 and (best is None or when - start < best[0]):
            best = (when - start, chain)
    return best


def _minimum_gap(hits: list[LocatedHit], stages: int, span: int) -> int:
    """Smallest feasible adjacent gap before imposing any total window."""
    # Any complete span is an upper bound. Loosening a gap preserves feasibility.
    low, high = 1, span
    while low < high:
        mid = (low + high) // 2
        if _shortest(hits, stages, mid) is None:
            low = mid + 1
        else:
            high = mid
    return low


def _profile(
    orch: Orchestrator,
    events: list[EventRecord],
    stages: int,
    target: Pair,
    window: int | None,
    *,
    include_lines: bool = False,
    max_gap: int | None = None,
) -> dict[str, Any]:
    profile = orch.profile
    vendor = profile.name
    keys = {}
    for field in _FIELDS:
        native = profile.detection_field_name(field, log_type="utm", subtype="ips")
        if native is None:
            return dict(verdict="blocked", reason="unmapped", field=field)
        keys[field] = native
    keys["direction"] = _DIRECTION[vendor]
    # Build the lookup from the synthetic signature vocabulary. Neither control
    # labels nor the engine's private stage marker enter the observation.
    lookup = {}
    for i, (name, severity, signatures) in enumerate(_IPS_STAGES[:stages]):
        native_level = _SEVERITY[severity] if vendor == "checkpoint" else severity
        for signature, identifier in signatures:
            lookup[signature, identifier, native_level, name == "exfil"] = i

    pairs: dict[Pair, list[LocatedHit]] = defaultdict(list)
    faults: Counter[str] = Counter()
    first = None
    outgoing_rows = 0
    for line, event in enumerate(events, 1):
        record = parse_cef_line(orch.render_line(event))
        invalid = []
        for logical in _FIELDS:
            native = keys[logical]
            expected = _value(event, logical)
            try:
                valid = expected is not None and _matches(
                    profile, event, logical, native, expected, record
                )
            except (ValueError, KeyError):
                valid = False
            if not valid:
                invalid.append(logical)
        direction = record.get(keys["direction"])
        if vendor != "fortigate":
            direction = {"0": "incoming", "1": "outgoing"}.get(direction or "")
        if (
            not direction
            or direction != event.extra.get("direction")
            or (vendor == "paloalto" and record.get("cn2Label") != "Direction")
        ):
            invalid.append("direction")
        if invalid:
            faults.update(invalid)
            first = first or line
            continue

        outgoing = direction == "outgoing"
        outgoing_rows += int(outgoing)
        src, dst = record[keys["src"]], record[keys["dst"]]
        pair = (dst, src) if outgoing else (src, dst)
        stage = lookup.get(
            (
                record[keys["FTNTFGTattack"]],
                record[keys["FTNTFGTattackid"]],
                record[keys["FTNTFGTseverity"]],
                outgoing,
            )
        )
        if stage is not None:
            pairs[pair].append((event_epoch(record), stage, line))

    if faults:
        return dict(
            verdict="blocked",
            reason="invalid_fields",
            faults=faults,
            first_fault_line=first,
            native=keys,
        )
    sequences = {pair: _shortest(hits, stages, max_gap) for pair, hits in pairs.items()}
    matched = {
        pair
        for pair, match in sequences.items()
        if match is not None and (window is None or match[0] <= window)
    }
    reverse = sum(
        shortest_span([(t, stages - 1 - s) for t, s, _ in hits], stages) is not None
        for hits in pairs.values()
    )
    sequence = sequences.get(target)
    minimum = sequence[0] if sequence else None
    reason = None
    gap_floor = None
    if max_gap is not None and target in pairs:
        unrestricted = _shortest(pairs[target], stages)
        if unrestricted:
            gap_floor = _minimum_gap(pairs[target], stages, unrestricted[0])
    if minimum is None:
        reason = "gap_too_short" if gap_floor is not None else "missing_sequence"
    elif matched - {target}:
        reason = "ordered_control"
    elif reverse != 1:
        reason = "unexpected_reverse_count"
    elif target not in matched:
        reason = "window_too_short"
    result: dict[str, Any] = dict(
        verdict="blocked" if reason else "pass",
        reason=reason,
        native=keys,
        outgoing_rows=outgoing_rows,
        minimum_seconds=minimum,
        ordered_pairs=len(matched),
        other_ordered_pairs=len(matched - {target}),
        reverse_pairs=reverse,
        all_stages_pairs=sum(len({s for _, s, _ in hits}) == stages for hits in pairs.values()),
    )
    if max_gap is not None:
        result["minimum_gap_seconds"] = gap_floor
        if sequence:
            times = {line: t for t, _, line in pairs[target]}
            result["stage_gaps_seconds"] = [times[b] - times[a] for a, b in pairwise(sequence[1])]
    if (include_lines or max_gap is not None) and sequence:
        result["stage_lines"] = list(sequence[1])
    return result


def _sample(
    planner: Orchestrator,
    renderers: dict[str, Orchestrator],
    seed: int,
    intensity: str,
    window: int | None,
    *,
    include_lines: bool,
    max_gap: int | None,
) -> dict[str, Any]:
    plan = planner.build_plan(
        RunRequest(
            technique_id="REP-022",
            seed=seed,
            intensity=intensity,
            controls="both",
            no_send=True,
        )
    )
    positive = [e for e in plan.events if e.control == "positive"]
    negative = [e for e in plan.events if e.control == "negative"]
    if (
        plan.truncated
        or not positive
        or not negative
        or not alert_order(plan, positive, negative)[0]
        or not positive[0].src
        or not positive[0].dst
    ):
        raise ValueError("incomplete plan or controls")
    target = (positive[0].src, positive[0].dst)
    stages = int(plan.effective_params["stages"])
    profiles = {
        vendor: _profile(
            renderer,
            plan.events,
            stages,
            target,
            window,
            include_lines=include_lines,
            max_gap=max_gap,
        )
        for vendor, renderer in renderers.items()
    }
    return dict(
        intensity=intensity,
        seed=seed,
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        stages=stages,
        profiles=profiles,
        verdict="pass" if all(p["verdict"] == "pass" for p in profiles.values()) else "blocked",
    )


def _comparison(plans: list[dict[str, Any]], windows: list[int]) -> dict[str, Any]:
    """Only estimate a common minimum when all controls pass before applying the total window."""
    samples = [
        dict(
            seed=p["seed"],
            intensity=p["intensity"],
            vendor=vendor,
            minimum_seconds=row["minimum_seconds"],
        )
        for p in plans
        for vendor, row in p["profiles"].items()
        if row["verdict"] == "pass"
    ]
    total = sum(len(p["profiles"]) for p in plans)
    report: dict[str, Any] = dict(
        schema="replicant-ips-windows-1",
        plans=plans,
        samples=total,
        minimum_seconds=None,
        limiting_samples=[],
        windows=[],
        verdict="blocked",
    )
    if len(samples) != total:
        return dict(report, reason="incomplete_measurements", blocked_samples=total - len(samples))
    minimum = max(s["minimum_seconds"] for s in samples)
    report.update(
        minimum_seconds=minimum,
        limiting_samples=[s for s in samples if s["minimum_seconds"] == minimum],
        verdict="pass",
    )
    for window in windows:
        misses = [s for s in samples if s["minimum_seconds"] > window]
        report["windows"].append(
            dict(
                window_seconds=window,
                matched_samples=total - len(misses),
                missed_samples=misses,
                verdict="blocked" if misses else "pass",
            )
        )
        if misses:
            report["verdict"] = "blocked"
    return report


def _selections(value: Any) -> list[Any]:
    """Older Python callers supply scalars. The CLI permits multiple selections."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def review(args: argparse.Namespace) -> dict[str, Any]:
    seeds = _selections(args.seed) or [1337]
    levels = _selections(args.intensity) or ["low"]
    windows = _selections(args.window_seconds)
    gaps = _selections(getattr(args, "max_gap_seconds", None))
    if len(gaps) > 1 or any(type(g) is not int or g < 1 for g in gaps):
        raise ValueError("choose one positive maximum gap")
    max_gap = gaps[0] if gaps else None
    vendors = args.vendor or VENDORS
    if (
        min(seeds) < 0
        or any(w < 1 for w in windows)
        or any(len(items) != len(set(items)) for items in (seeds, levels, windows, vendors))
    ):
        raise ValueError("invalid selection")
    catalog = load_catalog(TECHNIQUE_CATALOG)
    planner = Orchestrator(catalog, Settings())
    renderers = {v: Orchestrator(catalog, Settings(vendor=v)) for v in vendors}
    single = len(seeds) == len(levels) == 1 and len(windows) <= 1
    window = windows[0] if single and windows else None
    plans = [
        _sample(planner, renderers, seed, level, window, include_lines=not single, max_gap=max_gap)
        for seed, level in product(seeds, levels)
    ]
    common: dict[str, Any] = dict(
        technique="REP-022",
        scope="Local ordered IPS stages only, independent of action filters",
    )
    if max_gap is not None:
        common["max_gap_seconds"] = max_gap
    if single:
        return dict(common, schema="replicant-ips-sequence-1", window_seconds=window, **plans[0])
    return dict(common, **_comparison(plans, windows))


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--seed", type=int, action="append", help="Repeat for additional seeds")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), action="append")
    cli.add_argument(
        "--window-seconds", type=int, action="append", help="Repeat to compare inclusive spans"
    )
    cli.add_argument(
        "--max-gap-seconds",
        type=int,
        action="append",
        help="One inclusive limit between consecutive stages on the same sequence",
    )
    try:
        data = review(cli.parse_args())
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(
            verdict="inconclusive", reason="Check the gaps, window, controls and CEF rendering."
        )
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
