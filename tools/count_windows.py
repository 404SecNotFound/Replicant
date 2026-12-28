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
from dataclasses import dataclass
from itertools import product
from typing import TYPE_CHECKING, Any, TypeVar

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import ScenarioPlan
from replicant.validation.evaluator import _value
from replicant.validation.sources.file import event_epoch, parse_cef_line
from tools.value_review import _matches

if TYPE_CHECKING:
    from tools.parser_check import Row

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


def _shortest(hits: list[Hit], threshold: int) -> dict[str, int] | None:
    """Find the tightest crossing, keeping the earliest finish on equal spans."""
    ordered = sorted(hits)
    active: Counter[str | int] = Counter()
    left = 0
    best = None
    for when, line, value in ordered:
        active[value] += 1
        while len(active) >= threshold:
            start, first, old = ordered[left]
            # The lower edge is open, so equal timestamps require one second.
            seconds = when - start + 1
            if best is None or seconds < best["window_seconds"]:
                best = dict(window_seconds=seconds, start_line=first, end_line=line)
            active[old] -= 1
            if not active[old]:
                del active[old]
            left += 1
    return best


@dataclass
class _WindowRange:
    """Intersect whole-second intervals, keeping source lines for the limiting samples."""

    positive: dict[str, Any] | None = None
    benign: dict[str, Any] | None = None
    unreachable: dict[str, Any] | None = None
    field_blocker: bool = False

    def include(
        self, groups: dict[Key, list[Hit]], target: Key, threshold: int, **sample: Any
    ) -> None:
        positive = _shortest(groups[target], threshold)
        if positive is None:
            if self.unreachable is None:
                self.unreachable = sample
            return
        if self.positive is None or positive["window_seconds"] > self.positive["window_seconds"]:
            self.positive = dict(sample, **positive)

        # An export may list the same groups in any order. Break ties by source line.
        crossings = (_shortest(rows, threshold) for key, rows in groups.items() if key != target)
        benign = min(
            (row for row in crossings if row is not None),
            key=lambda row: (row["window_seconds"], row["end_line"]),
            default=None,
        )
        if benign and (
            self.benign is None or benign["window_seconds"] < self.benign["window_seconds"]
        ):
            self.benign = dict(sample, **benign)

    def report(self) -> dict[str, Any]:
        if self.field_blocker:
            return dict(status="field_blocker")
        if self.unreachable is not None:
            return dict(status="unreachable", sample=self.unreachable)
        if self.positive is None:
            raise ValueError("missing positive group")
        lower = self.positive["window_seconds"]
        upper = self.benign["window_seconds"] - 1 if self.benign else None
        sources = dict(positive=self.positive, benign=self.benign)
        if upper is not None and lower > upper:
            return dict(sources, status="conflict")
        return dict(sources, status="available", minimum_seconds=lower, maximum_seconds=upper)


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


def _parse(
    orch: Orchestrator,
    technique: str,
    events: list[EventRecord],
) -> tuple[dict[Key, list[Hit]], dict[str, Any] | None]:
    profile = orch.profile
    keys = {}
    for logical in ("src", "dst", "dpt", "rt", "act"):
        native = profile.detection_field_name(logical, log_type="traffic", subtype="forward")
        if native is None:
            return {}, dict(verdict="blocked", reason="unmapped", field=logical)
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
                return {}, dict(
                    verdict="blocked", reason="field", field=logical, first_fault_line=line
                )
        # Every action was checked above. Only the deny-only case counts rows.
        key, value = _group(
            technique, record[keys["src"]], record[keys["dst"]], int(record[keys["dpt"]]), line
        )
        groups[key].append((event_epoch(record), line, value))

    return groups, None


def _score(
    groups: dict[Key, list[Hit]], target: Key, seconds: int, threshold: int
) -> dict[str, Any]:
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


@dataclass(frozen=True)
class Options:
    windows: tuple[int, ...] = (60,)
    threshold: int | None = None
    window_range: bool = False

    def validate(self, technique: str) -> None:
        if (
            technique not in _CASES
            or not self.windows
            or min(self.windows) < 1
            or len(set(self.windows)) != len(self.windows)
            or (self.threshold is not None and self.threshold < 1)
        ):
            raise ValueError("invalid count review scope")


def evaluate(plan: ScenarioPlan, rows: list[Row], options: Options) -> dict[str, Any]:
    """Score complete parser rows after the line-by-line comparison has passed."""
    technique = plan.technique_id
    axis, default = _CASES[technique]
    threshold = default if options.threshold is None else options.threshold
    target = _target(technique, plan.events, int(plan.effective_params[axis]))
    groups: dict[Key, list[Hit]] = defaultdict(list)
    for row in rows:
        src, dst = row.fields["src"], row.fields["dst"]
        port, when = row.fields["dpt"], row.fields["eventtime"]
        if not (
            isinstance(src, str)
            and isinstance(dst, str)
            and isinstance(port, int)
            and isinstance(when, int)
        ):
            raise ValueError("incomplete count fields")
        key, value = _group(technique, src, dst, port, row.line)
        groups[key].append((when, row.line, value))
    windows = [
        dict(window_seconds=seconds, **_score(groups, target, seconds, threshold))
        for seconds in options.windows
    ]
    result: dict[str, Any] = dict(
        axis=axis,
        threshold=threshold,
        windows=windows,
        verdict="pass" if all(w["verdict"] == "pass" for w in windows) else "fail",
    )
    if options.window_range:
        bounds = _WindowRange()
        bounds.include(groups, target, threshold)
        result["window_range"] = bounds.report()
    return result


def _window(seconds: int, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Intersect ranges across plans without ever pooling their events."""
    result: dict[str, Any] = dict(
        window_seconds=seconds, results=rows, verdict="blocked", threshold_range=None
    )
    if any("reason" in r for r in rows):
        return dict(result, reason="field_blocker")
    lower = max(rows, key=lambda r: r["benign_peak"])
    upper = min(rows, key=lambda r: r["positive_peak"])
    low, high = lower["benign_peak"] + 1, upper["positive_peak"]

    def source(row: dict[str, Any]) -> dict[str, Any]:
        return {k: row[k] for k in ("seed", "intensity", "vendor")}

    result.update(
        lower_bound=dict(source(lower), minimum=low),
        upper_bound=dict(source(upper), maximum=high),
        missed_samples=sum(r["missed"] for r in rows),
        noisy_samples=sum(r["false_groups"] > 0 for r in rows),
    )
    if low > high:
        result["reason"] = "no_common_threshold"
    else:
        result["threshold_range"] = dict(minimum=low, maximum=high)
        if not (result["missed_samples"] or result["noisy_samples"]):
            result["verdict"] = "pass"
        else:
            result["reason"] = "threshold_outside_range"
    return result


_T = TypeVar("_T", str, int)


def _values(value: _T | list[_T] | None, default: _T) -> list[_T]:
    """Accept scalar selections from earlier replay scripts and repeatable CLI options."""
    if value is None:
        return [default]
    return value if isinstance(value, list) else [value]


def review(args: argparse.Namespace) -> dict[str, Any]:
    axis, default = _CASES[args.technique]
    seeds = _values(args.seed, 1337)
    levels = _values(args.intensity, "low")
    windows = _values(args.window_seconds, 60)
    vendors = args.vendor or VENDORS
    thresholds = _values(args.threshold, default)
    if (
        min(seeds) < 0
        or len(thresholds) != 1
        or thresholds[0] < 1
        or min(windows) < 1
        or any(len(set(items)) != len(items) for items in (seeds, levels, windows, vendors))
    ):
        raise ValueError("invalid request")
    count = thresholds[0]
    catalog = load_catalog(TECHNIQUE_CATALOG)
    planner = Orchestrator(catalog, Settings())
    renderers = {v: Orchestrator(catalog, Settings(vendor=v)) for v in vendors}
    results: dict[int, list[dict[str, Any]]] = {seconds: [] for seconds in windows}
    bounds = _WindowRange() if getattr(args, "window_range", False) else None
    plans = []
    single = len(seeds) == len(levels) == len(windows) == 1
    profiles = {}
    for seed, intensity in product(seeds, levels):
        plan = planner.build_plan(
            RunRequest(
                technique_id=args.technique,
                seed=seed,
                intensity=intensity,
                controls="both",
                no_send=True,
            )
        )
        if plan.truncated:
            raise ValueError("truncated plan")
        target = _target(args.technique, plan.events, int(plan.effective_params[axis]))
        plans.append(
            dict(
                seed=seed,
                intensity=intensity,
                events=len(plan.events),
                plan_sha256=plan_digest(plan.events),
            )
        )
        for vendor, renderer in renderers.items():
            groups, fault = _parse(renderer, args.technique, plan.events)
            if bounds is not None:
                if fault:
                    bounds.field_blocker = True
                else:
                    bounds.include(
                        groups, target, count, seed=seed, intensity=intensity, vendor=vendor
                    )
            for seconds in windows:
                score = fault or _score(groups, target, seconds, count)
                if single:
                    profiles[vendor] = score
                else:
                    results[seconds].append(
                        dict(seed=seed, intensity=intensity, vendor=vendor, **score)
                    )

    common: dict[str, Any] = dict(
        scope="Synthetic count conditions only",
        technique=args.technique,
        axis=axis,
        threshold=count,
    )
    if bounds is not None:
        common["window_range"] = bounds.report()
    if single:
        return dict(
            common,
            schema="replicant-count-windows-1",
            **plans[0],
            window_seconds=windows[0],
            profiles=profiles,
            verdict="pass" if all(r["verdict"] == "pass" for r in profiles.values()) else "blocked",
        )
    comparisons = [_window(seconds, rows) for seconds, rows in results.items()]
    return dict(
        common,
        schema="replicant-count-review-1",
        plans=plans,
        windows=comparisons,
        verdict="pass" if all(w["verdict"] == "pass" for w in comparisons) else "blocked",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique", choices=_CASES)
    cli.add_argument(
        "--window-range",
        action="store_true",
        help="Find the inclusive range of windows that separates all samples",
    )
    cli.add_argument("--seed", type=int, action="append", help="Repeat for additional plans")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), action="append")
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--threshold", type=int, action="append", help="Match at this count or higher")
    cli.add_argument(
        "--window-seconds", type=int, action="append", help="Repeat to compare windows"
    )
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
