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
"""Compare the same two REP-001 revisions on disjoint synthetic benchmark samples."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from tools import specificity as sp
from tools.review_inputs import Once


def _samples(args: argparse.Namespace) -> list[tuple[int, Path, Path]]:
    if (
        getattr(args, "repeated", False)
        or args.min_fewer_false_alerts < 0
        or (args.max_false_alerts is not None and args.max_false_alerts < 0)
    ):
        raise ValueError("supply each nonnegative limit once")
    if len(args.pair) < 2:
        raise ValueError("supply at least two pairs")
    plans: set[int] = set()
    samples = []
    for raw, before, after in args.pair:
        if not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or int(raw) >= 2**32:
            raise ValueError("use unsigned 32-bit seeds")
        seed = int(raw)
        # Each fixture builds consecutive plans, starting at its supplied seed.
        group = range(seed, seed + sp.PLAN_GROUPS)
        if not plans.isdisjoint(group):
            raise ValueError("overlapping plan seeds")
        plans.update(group)
        samples.append((seed, Path(before), Path(after)))
    return samples


def _summary(seed: int, report: dict[str, Any], minimum: int) -> dict[str, Any]:
    baseline, candidate = report["baseline"], report["candidate"]
    reduction = baseline["false_alerts"] - candidate["false_alerts"]
    failed = []
    if report["verdict"] == "regression":
        failed.append("regression")
    if reduction < minimum:
        failed.append("reduction")
    changes = report.get("positive_changes", [])
    return dict(
        seed=seed,
        telemetry_sha256=candidate["telemetry_sha256"],
        positive_cases=candidate["positive_cases"],
        missed_positives=len(candidate["missed_positive_cases"]),
        baseline_false_alerts=baseline["false_alerts"],
        candidate_false_alerts=candidate["false_alerts"],
        false_alerts_by_role=candidate["false_alerts_by_role"],
        fewer_false_alerts=reduction,
        noisier_entities=sum(c["change"] == "more_false_alerts" for c in report["changes"]),
        delayed_positives=sum("delay" in c["exceeded"] for c in changes),
        increased_repeats=sum("repeats" in c["exceeded"] for c in changes),
        failed=failed,
        verdict="fail" if failed else "pass",
    )


def review(args: argparse.Namespace) -> dict[str, Any]:
    result: dict[str, Any] = dict(
        scope="Synthetic REP-001 comparisons only", detection="not_run", verdict="inconclusive"
    )
    try:
        pairs = _samples(args)
    except ValueError as exc:
        return dict(result, reason=str(exc))
    rows = []
    identity = None
    for seed, before, after in pairs:
        try:
            baseline, first = sp._read_export(before, "baseline")
            candidate, second = sp._read_export(after, "candidate")
            _, truth, expected = sp._fixture(seed)
            report = sp.compare(
                truth,
                expected,
                baseline,
                candidate,
                max_missed_positives=0,
                max_delay_increase=0,
                max_extra_repeats=0,
                max_false_alerts=args.max_false_alerts,
            )
        except (OSError, ValueError):
            return dict(result, seed=seed, reason="check both exports and the fixture seed")
        current = (
            baseline.rule,
            baseline.rule_revision,
            candidate.rule_revision,
            baseline.parser_revision,
            baseline.observed_from,
            baseline.observed_through,
        )
        if identity is not None and current != identity:
            return dict(result, seed=seed, reason="rule, parser, revision order or window changed")
        identity = current
        if report["verdict"] == "inconclusive":
            return dict(result, seed=seed, reason="incomplete comparison")
        row = _summary(seed, report, args.min_fewer_false_alerts)
        row["export_sha256"] = dict(baseline=first, candidate=second)
        rows.append(row)
    fields = (
        "positive_cases",
        "missed_positives",
        "baseline_false_alerts",
        "candidate_false_alerts",
    )
    return dict(
        result,
        samples=rows,
        totals={name: sum(row[name] for row in rows) for name in fields},
        min_fewer_false_alerts=args.min_fewer_false_alerts,
        max_false_alerts=args.max_false_alerts,
        verdict="fail" if any(row["failed"] for row in rows) else "pass",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--pair",
        metavar=("SEED", "BASELINE", "CANDIDATE"),
        nargs=3,
        required=True,
        action="append",
        help="Repeat for at least two disjoint sets of plans",
    )
    parser.add_argument(
        "--min-fewer-false-alerts",
        type=int,
        action=Once,
        default=0,
        help="Minimum reduction required on every sample",
    )
    parser.add_argument(
        "--max-false-alerts",
        type=int,
        action=Once,
        help="Maximum candidate false alerts on each sample",
    )
    report = review(parser.parse_args())
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
