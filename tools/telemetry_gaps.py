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
"""Diagnose telemetry coverage in a local REP-001 benchmark export, without scoring alerts."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from tools import specificity as sp
from tools.event_diff import mapping_diff
from tools.evidence_json import load_evidence
from tools.review_inputs import Once


def _eligibility(cases: list[dict[str, Any]], exact: Counter[sp.Event]) -> dict[str, Any]:
    """Compare the eighth exact in-window callback with the fixture's expected time."""
    times: dict[sp.Key, list[int]] = defaultdict(list)
    for row in exact.elements():
        if sp.START <= row.eventtime < sp.END:
            times[row.src, row.dst, row.dpt].append(row.eventtime)

    affected = []
    delays = []
    lost = 0
    for index, case in enumerate(cases, 1):
        if not case["positive"]:
            continue
        observed = sorted(times[case["src"], case["dst"], case["dpt"]])
        delay = None
        if len(observed) < 8:
            lost += 1
        else:
            delay = observed[7] - case["eligible"]
            delays.append(delay)
            if delay == 0:
                continue
        affected.append(
            dict(
                case=index,
                role=case["role"],
                exact_rows=len(observed),
                status="lost" if delay is None else "delayed",
                delay_seconds=delay,
            )
        )
    return dict(
        on_time=delays.count(0),
        delayed=len(affected) - lost,
        lost=lost,
        max_delay_seconds=max(delays, default=None),
        affected=affected,
    )


def diagnose(path: Path, seed: int, *, ongoing: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = dict(
        scope=f"REP-001 {'ongoing' if ongoing else 'standard'} synthetic fixture",
        seed=seed,
        verdict="inconclusive",
        detection="not_run",
    )
    try:
        payload = load_evidence(path.read_bytes())
        _, truth, expected = sp._fixture(seed, ongoing=ongoing)
        if payload.get("telemetry_sha256") != truth["telemetry_sha256"]:
            return dict(result, issues=["fixture_mismatch"])
        export = sp.Export.model_validate(payload)
    except ValidationError as exc:
        # Only report known field names. Input values and extra keys may be private.
        invalid: Counter[str] = Counter()
        for error in exc.errors(include_input=False):
            loc = error["loc"]
            if (
                len(loc) == 3
                and loc[0] == "events"
                and isinstance(loc[2], str)
                and loc[2] in sp.Event.model_fields
            ):
                invalid[loc[2]] += 1
        return dict(result, issues=["invalid_export"], invalid_event_fields=dict(invalid))
    except (OSError, ValueError):
        return dict(result, issues=["invalid_input"])
    rows = export.events
    if rows is None:
        return dict(result, issues=["missing_events"])

    issues = []
    if not export.complete:
        issues.append("incomplete_export")
    if export.observed_from > truth["warmup_start"]:
        issues.append("late_query_start")
    if export.observed_through < sp.END - 1:
        issues.append("short_window")
    if export.parsed_events != len(rows):
        issues.append("parsed_count_mismatch")

    difference = mapping_diff(expected, rows, sp.Event.model_fields)
    expected_counts = Counter(expected)
    missing = expected_counts - Counter(rows)
    warmup = sum(count for row, count in missing.items() if row.eventtime < sp.START)
    affected = {(r.src, r.dst, r.dpt) for r in missing}
    roles: Counter[str] = Counter()
    # A duplicate or a value on another tuple cannot stand in for a missing callback.
    eligibility = _eligibility(truth["cases"], expected_counts - missing)
    for case in truth["cases"]:
        key = (case["src"], case["dst"], case["dpt"])
        if key in affected:
            roles[case["role"]] += 1
    if not issues:
        result["verdict"] = "gaps" if missing or difference["unexpected"] else "match"
    return dict(
        result,
        **difference,
        issues=issues,
        expected_rows=len(expected),
        observed_rows=len(rows),
        reported_rows=export.parsed_events,
        missing_by_window=dict(warmup=warmup, evaluation=missing.total() - warmup),
        affected_by_role=dict(roles),
        positive_below_eight_exact=eligibility["lost"],
        eligibility=eligibility,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("export", type=Path)
    parser.add_argument("--seed", type=int, action=Once, default=1337)
    parser.add_argument(
        "--ongoing", action="store_true", help="Check the fixture with ongoing positive history"
    )
    args = parser.parse_args()
    if getattr(args, "repeated", False):
        parser.error("supply --seed once")
    report = diagnose(args.export, args.seed, ongoing=args.ongoing)
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"match": 0, "gaps": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
