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
import time
from pathlib import Path
from typing import Any

from tools import specificity as sp
from tools.review_inputs import Once, export_age


def _seed(raw: str) -> int:
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or int(raw) >= 2**32:
        raise ValueError("use unsigned 32-bit seeds")
    return int(raw)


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
        seed = _seed(raw)
        # Each fixture builds consecutive plans, starting at its supplied seed.
        group = range(seed, seed + sp.PLAN_GROUPS)
        if not plans.isdisjoint(group):
            raise ValueError("overlapping plan seeds")
        plans.update(group)
        samples.append((seed, Path(before), Path(after)))
    return samples


def _ages(
    args: argparse.Namespace, seeds: set[int], now: int
) -> dict[int, dict[str, dict[str, Any]]]:
    """Bind owner-supplied times by plan, never by argument position or file mtime."""
    limit = getattr(args, "max_skew_seconds", None)
    if limit is not None and (limit < 0 or args.max_days is None):
        raise ValueError("a nonnegative skew limit requires --max-days and all observation times")
    if args.max_days is None and not args.observed_at:
        return {}
    if args.max_days is None or args.max_days < 1:
        raise ValueError("supply a positive --max-days with observation times")
    ages: dict[int, dict[str, dict[str, Any]]] = {}
    for raw, first, second in args.observed_at:
        seed = _seed(raw)
        if seed not in seeds or seed in ages:
            raise ValueError("supply one observation pair for each selected seed")
        ages[seed] = {}
        for side, stamp in (("baseline", first), ("candidate", second)):
            if not stamp.isascii() or not stamp.isdecimal() or len(stamp) > 19:
                raise ValueError("use Unix seconds for each observation")
            age = export_age(int(stamp), now, args.max_days)
            if age["status"] == "invalid":
                raise ValueError("observation times must be positive and cannot be future")
            ages[seed][side] = age
    if ages.keys() != seeds:
        raise ValueError("supply both observation times for every seed")
    return ages


def _summary(
    seed: int, report: dict[str, Any], minimum: int, roles: dict[str, int]
) -> dict[str, Any]:
    baseline, candidate = report["baseline"], report["candidate"]
    reduction = baseline["false_alerts"] - candidate["false_alerts"]
    failed = []
    if report["verdict"] == "regression":
        failed.append("regression")
    if reduction < minimum:
        failed.append("reduction")
    checks = sp.role_checks(candidate["false_alerts_by_role"], roles)
    failed.extend(f"role:{role}" for role, check in checks.items() if not check["passed"])
    changes = report.get("positive_changes", [])
    row = dict(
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
    if roles:
        row["role_checks"] = checks
    return row


def _check_skew(panel: dict[str, Any], limit: int) -> None:
    """Check both within-sample and across-sample timing, including all ties."""
    inputs = []
    for row in panel["samples"]:
        pair = row["age"]
        for side, record in pair.items():
            inputs.append((record["observed_at"], dict(seed=row["seed"], side=side)))
        span = abs(pair["candidate"]["observed_at"] - pair["baseline"]["observed_at"])
        row["skew_seconds"] = span
        if span > limit and row["verdict"] == "pass":
            row["verdict"] = "inconclusive"

    stamps = [stamp for stamp, _ in inputs]
    first, last = min(stamps), max(stamps)
    panel["export_skew"] = dict(
        max_skew_seconds=limit,
        skew_seconds=last - first,
        earliest=[source for stamp, source in inputs if stamp == first],
        latest=[source for stamp, source in inputs if stamp == last],
        within_limit=last - first <= limit,
    )
    if last - first > limit and panel["age"]["status"] == "current":
        panel["age"]["status"] = "skew_exceeded"


def review(args: argparse.Namespace) -> dict[str, Any]:
    result: dict[str, Any] = dict(
        scope="Synthetic REP-001 comparisons only", detection="not_run", verdict="inconclusive"
    )
    try:
        pairs = _samples(args)
        now = int(time.time())
        ages = _ages(args, {seed for seed, _, _ in pairs}, now)
    except ValueError as exc:
        return dict(result, reason=str(exc))
    rows = []
    identity = None
    roles: dict[str, int] = {}
    for seed, before, after in pairs:
        try:
            _, truth, expected = sp._fixture(seed)
        except ValueError:
            return dict(result, seed=seed, reason="check the fixture seed")
        if args.max_role_alerts and not roles:
            try:
                roles = sp._role_limits(args.max_role_alerts, truth)
            except ValueError:
                return dict(result, reason="supply one nonnegative limit per selected benign role")
        try:
            baseline, first = sp._read_export(before, "baseline")
            candidate, second = sp._read_export(after, "candidate")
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
        row = _summary(seed, report, args.min_fewer_false_alerts, roles)
        row["export_sha256"] = dict(baseline=first, candidate=second)
        rows.append(row)
    fields = (
        "positive_cases",
        "missed_positives",
        "baseline_false_alerts",
        "candidate_false_alerts",
    )
    panel: dict[str, Any] = dict(
        result,
        samples=rows,
        totals={name: sum(row[name] for row in rows) for name in fields},
        min_fewer_false_alerts=args.min_fewer_false_alerts,
        max_false_alerts=args.max_false_alerts,
        verdict="fail" if any(row["failed"] for row in rows) else "pass",
    )
    if roles:
        panel["role_limits"] = roles
    if ages:
        expiry = min(side["expires_at"] for pair in ages.values() for side in pair.values())
        panel["age"] = dict(
            as_of=now,
            max_days=args.max_days,
            expires_at=expiry,
            status="stale" if now >= expiry else "current",
        )
        panel["measured_verdict"] = panel["verdict"]
        for row in rows:
            row["age"] = ages[row["seed"]]
            row["measured_verdict"] = row["verdict"]
            if row["verdict"] == "pass" and any(
                item["status"] == "stale" for item in row["age"].values()
            ):
                row["verdict"] = "inconclusive"
        if (limit := getattr(args, "max_skew_seconds", None)) is not None:
            _check_skew(panel, limit)
        if panel["verdict"] == "pass" and panel["age"]["status"] != "current":
            panel["verdict"] = "inconclusive"
    return panel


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
    parser.add_argument(
        "--max-role-alerts",
        nargs=2,
        metavar=("ROLE", "COUNT"),
        action="append",
        default=[],
        help="Maximum candidate alerts per sample for a benign role. Repeat for distinct roles.",
    )
    parser.add_argument(
        "--max-days", type=int, action=Once, help="Maximum age of every observation in days"
    )
    parser.add_argument(
        "--max-skew-seconds",
        type=int,
        action=Once,
        help="Maximum time between the earliest and latest observations across all samples",
    )
    parser.add_argument(
        "--observed-at",
        nargs=3,
        action="append",
        default=[],
        metavar=("SEED", "BASELINE", "CANDIDATE"),
        help="Unix seconds for each export. Repeat for each seed with --max-days.",
    )
    report = review(parser.parse_args())
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
