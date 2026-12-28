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
"""Check one REP-001 rule on the standard and ongoing synthetic histories."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from tools import specificity as sp
from tools.review_inputs import Once, observation_window


def _sample(
    path: Path, seed: int, ongoing: bool
) -> tuple[sp.Export, dict[str, Any], dict[str, Any], sp.AlertTimes]:
    export, digest = sp._read_export(path, "ongoing" if ongoing else "standard")
    _, truth, expected = sp._fixture(seed, ongoing=ongoing)
    if export.events is None or Counter(export.events) != Counter(expected):
        raise ValueError("missing or mismatched events")
    metrics, matches = sp._measure(truth, export, expected)
    summary = dict(
        telemetry_sha256=export.telemetry_sha256,
        export_sha256=digest,
        positive_cases=metrics["positive_cases"],
        misses=len(metrics["missed_positive_cases"]),
        false_alerts=metrics["false_alerts"],
    )
    return export, truth, summary, matches


def _identity(export: sp.Export) -> tuple[str, str, str, int, int]:
    return (
        export.rule,
        export.rule_revision,
        export.parser_revision,
        export.observed_from,
        export.observed_through,
    )


def review(standard: Path, ongoing: Path, seed: int) -> dict[str, Any]:
    """Vary the input history while holding the rule and scoring window fixed."""
    result: dict[str, Any] = dict(
        scope="Synthetic REP-001 history comparison",
        seed=seed,
        detection="not_run",
        verdict="inconclusive",
    )
    try:
        first, original, left, before = _sample(standard, seed, False)
        second, challenge, right, after = _sample(ongoing, seed, True)
    except (ValueError, OSError):
        return dict(result, reason="check seed, export order and complete parsed evidence")
    if _identity(first) != _identity(second):
        return dict(result, reason="rule, revision, parser or window changed")

    # Only the full-length positive role changes name between these fixtures.
    keys = ("src", "dst", "dpt", "positive", "eligible")
    if [[c[k] for k in keys] for c in original["cases"]] != [
        [c[k] for k in keys] for c in challenge["cases"]
    ]:
        return dict(result, reason="fixture cases are no longer aligned")

    changes = []
    counts: Counter[str] = Counter()
    for number, case in enumerate(challenge["cases"], 1):
        key = case["src"], case["dst"], case["dpt"]
        a, b = before[key], after[key]
        issues = []
        detail = dict(case=number, role=case["role"], standard_alerts=len(a), ongoing_alerts=len(b))
        if not case["positive"]:
            if len(a) == len(b):
                continue
            if len(b) > len(a):
                issues.append("more_false_alerts")
        elif not a or not b:
            status = "lost" if a else "recovered" if b else "missed_both"
            counts[status] += 1
            issues.append(status)
        else:
            delta = sp._positive_change(
                case, a, b, {"max_delay_increase": 0, "max_extra_repeats": 0}
            )
            if delta is None:
                continue
            issues.extend(delta["exceeded"])
            detail["delay_delta_seconds"] = delta["delay_delta_seconds"]
        changes.append(dict(detail, issues=issues))
    return dict(
        result,
        standard=left,
        ongoing=right,
        lost=counts["lost"],
        recovered=counts["recovered"],
        missed_both=counts["missed_both"],
        changes=changes,
        verdict="fail" if any(c["issues"] for c in changes) else "pass",
    )


def _age(args: argparse.Namespace) -> dict[str, Any] | None:
    days, limit, times = args.max_days, args.max_skew_seconds, args.observed_at
    if days is None and limit is None and times is None:
        return None
    if (
        days is None
        or times is None
        or any(not t.isascii() or not t.isdecimal() or len(t) > 19 for t in times)
    ):
        raise ValueError("provide both observation times and a maximum age")
    stamps = dict(zip(("standard", "ongoing"), map(int, times), strict=True))
    return observation_window(stamps, int(time.time()), days, limit)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("standard", type=Path)
    parser.add_argument("ongoing", type=Path)
    parser.add_argument("--seed", type=int, action=Once, default=1337)
    parser.add_argument("--max-days", type=int, action=Once, help="Maximum age of both exports")
    parser.add_argument(
        "--observed-at",
        nargs=2,
        action=Once,
        metavar=("STANDARD", "ONGOING"),
        help="Unix seconds for the two observations, in file order. Requires --max-days.",
    )
    parser.add_argument(
        "--max-skew-seconds",
        type=int,
        action=Once,
        help="Maximum time between observations, in either order",
    )
    args = parser.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise ValueError("supply the seed and each policy option once")
        age = _age(args)
    except ValueError as exc:
        report: dict[str, Any] = dict(
            verdict="inconclusive",
            detection="not_run",
            reason=str(exc),
        )
    else:
        report = review(args.standard, args.ongoing, args.seed)
        if age is not None and report["verdict"] != "inconclusive":
            report.update(age=age, measured_verdict=report["verdict"])
            if age["status"] != "current" and report["verdict"] == "pass":
                report["verdict"] = "inconclusive"
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
