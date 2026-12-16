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


def shortest_span(hits: list[Hit], stages: int) -> int | None:
    """Shortest strictly increasing subsequence covering stages 0 through stages - 1."""
    # For each prefix keep the latest feasible start. Process higher stages
    # first at a tied timestamp so two simultaneous hits cannot advance it.
    starts: dict[int, int] = {}
    best = None
    for when, stage in sorted(hits, key=lambda hit: (hit[0], -hit[1])):
        if stage == 0:
            starts[stage] = when
        elif stage - 1 in starts:
            starts[stage] = starts[stage - 1]
        else:
            continue
        if stage == stages - 1:
            span = when - starts[stage]
            best = span if best is None else min(best, span)
    return best


def _profile(
    orch: Orchestrator, events: list[EventRecord], stages: int, target: Pair, window: int | None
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

    pairs: dict[Pair, list[Hit]] = defaultdict(list)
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
            pairs[pair].append((event_epoch(record), stage))

    if faults:
        return dict(
            verdict="blocked",
            reason="invalid_fields",
            faults=faults,
            first_fault_line=first,
            native=keys,
        )
    spans = {pair: shortest_span(hits, stages) for pair, hits in pairs.items()}
    matched = {
        pair
        for pair, span in spans.items()
        if span is not None and (window is None or span <= window)
    }
    reverse = sum(
        shortest_span([(t, stages - 1 - s) for t, s in hits], stages) is not None
        for hits in pairs.values()
    )
    minimum = spans.get(target)
    reason = None
    if minimum is None:
        reason = "missing_sequence"
    elif matched - {target}:
        reason = "ordered_control"
    elif reverse != 1:
        reason = "unexpected_reverse_count"
    elif target not in matched:
        reason = "window_too_short"
    return dict(
        verdict="blocked" if reason else "pass",
        reason=reason,
        native=keys,
        outgoing_rows=outgoing_rows,
        minimum_seconds=minimum,
        ordered_pairs=len(matched),
        other_ordered_pairs=len(matched - {target}),
        reverse_pairs=reverse,
        all_stages_pairs=sum(len({s for _, s in hits}) == stages for hits in pairs.values()),
    )


def review(args: argparse.Namespace) -> dict[str, Any]:
    if args.window_seconds is not None and args.window_seconds < 1:
        raise ValueError("invalid window")
    catalog = load_catalog(TECHNIQUE_CATALOG)
    plan = Orchestrator(catalog, Settings()).build_plan(
        RunRequest(
            technique_id="REP-022",
            seed=args.seed,
            intensity=args.intensity,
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
            Orchestrator(catalog, Settings(vendor=vendor)),
            plan.events,
            stages,
            target,
            args.window_seconds,
        )
        for vendor in (args.vendor or VENDORS)
    }
    return dict(
        schema="replicant-ips-sequence-1",
        technique=plan.technique_id,
        scope="Local ordered IPS stages only, independent of action filters",
        intensity=args.intensity,
        seed=args.seed,
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        stages=stages,
        window_seconds=args.window_seconds,
        profiles=profiles,
        verdict="pass" if all(p["verdict"] == "pass" for p in profiles.values()) else "blocked",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument(
        "--window-seconds", type=int, help="Inclusive maximum span from first to last stage"
    )
    try:
        data = review(cli.parse_args())
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(verdict="inconclusive", reason="Check the window, controls and CEF rendering.")
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
