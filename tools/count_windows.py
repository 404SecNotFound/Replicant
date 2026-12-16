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
"""Review count thresholds on three paired, locally parsed CEF fixtures."""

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
from replicant.validation.evaluator import _value
from replicant.validation.sources.file import event_epoch, parse_cef_line
from tools.value_review import _matches

# Count distinct values for REP-002/003 and individual denials for REP-010.
# Default thresholds are one above the stated per-minute benign ceilings.
_CASES = {
    "REP-002": ("unique_ports", 11),
    "REP-003": ("unique_hosts", 11),
    "REP-010": ("denies", 6),
}
Key = tuple[str, str | int]
Hit = tuple[int, int, str | int]  # Unix second, source line, counted value


def measure(hits: list[Hit], seconds: int, threshold: int) -> tuple[int, int | None]:
    """Peak distinct count and first crossing in (time - seconds, time]."""
    ordered = sorted(hits)
    active: Counter[str | int] = Counter()
    left = peak = 0
    first = None
    for when, line, value in ordered:
        while ordered[left][0] <= when - seconds:
            old = ordered[left][2]
            active[old] -= 1
            if not active[old]:
                del active[old]
            left += 1
        active[value] += 1
        peak = max(peak, len(active))
        if first is None and len(active) >= threshold:
            first = line
    return peak, first


def _group(technique: str, src: str, dst: str, port: int, line: int) -> tuple[Key, str | int]:
    if technique == "REP-002":
        return (src, dst), port
    if technique == "REP-003":
        return (src, port), dst
    return (src, ""), line


def _target(technique: str, events: list[EventRecord], expected: int) -> Key:
    """Require a single positive group and disjoint matched controls before scoring."""
    positive: set[Key] = set()
    negative: set[Key] = set()
    values: dict[str, Counter[tuple[str, int, str]]] = defaultdict(Counter)
    distinct: set[str | int] = set()
    for line, e in enumerate(events, 1):
        if not e.src or not e.dst or not e.dpt or (e.log_type, e.subtype) != ("traffic", "forward"):
            raise ValueError("incomplete traffic")
        if technique == "REP-010" and e.action != "deny":
            raise ValueError("unexpected action")
        key, value = _group(technique, e.src, e.dst, e.dpt, line)
        if e.control == "positive":
            positive.add(key)
            distinct.add(value)
        else:
            negative.add(key)
        # The vertical fixture deliberately varies the benign destination.
        dst = "" if technique == "REP-002" else e.dst
        values[e.control][dst, e.dpt, e.action] += 1
    if (
        len(positive) != 1
        or not negative
        or positive & negative
        or len(events) != 2 * expected
        or len(distinct) != expected
        or values["positive"].total() != expected
        or values["positive"] != values["negative"]
    ):
        raise ValueError("unmatched controls")
    return positive.pop()


def _profile(
    orch: Orchestrator,
    technique: str,
    events: list[EventRecord],
    target: Key,
    seconds: int,
    threshold: int,
) -> dict[str, Any]:
    profile = orch.profile
    keys = {}
    for logical in ("src", "dst", "dpt", "rt", "act"):
        native = profile.detection_field_name(logical, log_type="traffic", subtype="forward")
        if native is None:
            return dict(verdict="blocked", reason="unmapped", field=logical)
        keys[logical] = native

    groups: dict[Key, list[Hit]] = defaultdict(list)
    for line, event in enumerate(events, 1):
        record = parse_cef_line(orch.render_line(event))
        for logical, native in keys.items():
            expected = _value(event, logical)
            try:
                ok = expected is not None and _matches(
                    profile, event, logical, native, expected, record
                )
            except (KeyError, ValueError):
                ok = False
            if not ok:
                return dict(verdict="blocked", reason="field", field=logical, first_fault_line=line)
        # Every action was checked above. Only the deny-only case counts rows.
        key, value = _group(
            technique, record[keys["src"]], record[keys["dst"]], int(record[keys["dpt"]]), line
        )
        groups[key].append((event_epoch(record), line, value))

    peaks = {k: measure(rows, seconds, threshold) for k, rows in groups.items()}
    positive, first = peaks.pop(target)
    benign = max(peak for peak, _ in peaks.values())
    false = [n for _, n in peaks.values() if n is not None]
    return dict(
        verdict="pass" if first is not None and not false else "blocked",
        positive_peak=positive,
        benign_peak=benign,
        benign_groups=len(peaks),
        threshold_range=dict(minimum=benign + 1, maximum=positive) if positive > benign else None,
        missed=first is None,
        first_match_line=first,
        false_groups=len(false),
        first_false_line=min(false, default=None),
    )


def review(args: argparse.Namespace) -> dict[str, Any]:
    axis, default = _CASES[args.technique]
    threshold = default if args.threshold is None else args.threshold
    if args.seed < 0 or threshold < 1 or args.window_seconds < 1:
        raise ValueError("invalid request")
    catalog = load_catalog(TECHNIQUE_CATALOG)
    plan = Orchestrator(catalog, Settings()).build_plan(
        RunRequest(
            technique_id=args.technique,
            seed=args.seed,
            intensity=args.intensity,
            controls="both",
            no_send=True,
        )
    )
    if plan.truncated:
        raise ValueError("truncated plan")
    target = _target(args.technique, plan.events, int(plan.effective_params[axis]))
    profiles = {
        v: _profile(
            Orchestrator(catalog, Settings(vendor=v)),
            args.technique,
            plan.events,
            target,
            args.window_seconds,
            threshold,
        )
        for v in (args.vendor or VENDORS)
    }
    return dict(
        schema="replicant-count-windows-1",
        scope="Synthetic count conditions only",
        technique=args.technique,
        seed=args.seed,
        intensity=args.intensity,
        axis=axis,
        window_seconds=args.window_seconds,
        threshold=threshold,
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        profiles=profiles,
        verdict="pass" if all(r["verdict"] == "pass" for r in profiles.values()) else "blocked",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique", choices=_CASES)
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--threshold", type=int, help="Match at this count or higher")
    cli.add_argument("--window-seconds", type=int, default=60)
    try:
        report = review(cli.parse_args())
    except (KeyError, ValueError, OSError, OverflowError):
        report = dict(
            verdict="inconclusive", reason="Check the request, complete controls and CEF."
        )
    print(json.dumps(dict(report, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
