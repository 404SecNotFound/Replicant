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
"""Compare a dated history of synthetic REP-001 rule exports against one fixture."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from tools import specificity
from tools.coverage_snapshot import DAY, expires_at
from tools.review_inputs import Once


def _delta(pair: dict[str, Any]) -> dict[str, Any]:
    counts = Counter(row["change"] for row in pair["changes"])
    changes = pair.get("positive_changes", [])
    result: dict[str, Any] = dict(
        verdict=pair["verdict"],
        new_misses=counts["missed_positive"],
        recovered=counts["recovered_positive"],
        noisier_entities=counts["more_false_alerts"],
        quieter_entities=counts["fewer_false_alerts"],
        slower_positives=sum(row["delay_delta_seconds"] > 0 for row in changes),
        extra_repeat_entities=sum(row["repeat_delta"] > 0 for row in changes),
    )
    if pair.get("limits"):
        result["relative_checks"] = specificity.relative_summary(pair)
    return result


def _point(
    observed: int,
    digest: str,
    metrics: dict[str, Any],
    limits: dict[str, int],
    positive_checks: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    misses = len(metrics["missed_positive_cases"])
    positives = metrics["positive_cases"]
    point: dict[str, Any] = dict(
        observed_at=observed,
        export_sha256=digest,
        revision=metrics["rule_revision"],
        missed_positives=misses,
        recall=(positives - misses) / positives,
        false_alerts=metrics["false_alerts"],
        false_alerts_by_role=metrics["false_alerts_by_role"],
        repeat_alerts=metrics["repeat_alerts"],
        delay_seconds=metrics["seconds_from_eighth_callback"],
        vs_previous=None,
        vs_first=None,
    )
    if limits:
        point["checks"] = specificity._candidate_checks(metrics, limits) | positive_checks
    return point


def _failure_history(points: list[dict[str, Any]]) -> str:
    """Count adjacent failed observations independently for each absolute limit."""
    previous: dict[str, Any] = {}
    for point in points:
        for name, check in point["checks"].items():
            prior = previous.get(name, {})
            # An unmeasured point breaks adjacency without establishing a pass.
            if check["passed"] is not False:
                check.update(consecutive_failures=0, failing_since=None)
            else:
                check.update(
                    consecutive_failures=prior.get("consecutive_failures", 0) + 1,
                    failing_since=prior.get("failing_since") or point["observed_at"],
                )
        previous = point["checks"]
    statuses = [check["passed"] for check in previous.values()]
    if False in statuses:
        return "fail"
    return "inconclusive" if None in statuses else "pass"


def _freshness_gaps(points: list[dict[str, Any]], now: int) -> dict[str, Any]:
    """Measure elapsed time without an unexpired observation since the first test."""
    intervals = []
    for index, point in enumerate(points, 1):
        start = point["expires_at"]
        end = points[index]["observed_at"] if index < len(points) else None
        # Replacement at expiry is seamless. An open gap starts at expiry even
        # when the review occurs in that second and no time has elapsed yet.
        if (end is not None and end <= start) or now < start:
            continue
        intervals.append(
            dict(
                after_point=index,
                started_at=start,
                ended_at=end,
                seconds=(now if end is None else end) - start,
            )
        )
    return dict(
        intervals=intervals,
        total_seconds=sum(gap["seconds"] for gap in intervals),
        longest_seconds=max((gap["seconds"] for gap in intervals), default=0),
    )


def trends(
    seed: int,
    observations: list[list[str]],
    now: int,
    *,
    max_days: int | None = None,
    warn_days: int | None = None,
    max_gap_seconds: int | None = None,
    max_total_gap_seconds: int | None = None,
    max_gap_count: int | None = None,
    max_missed_positives: int | None = None,
    max_false_alerts: int | None = None,
    max_role_alerts: list[list[str]] | None = None,
    max_delay_seconds: int | None = None,
    max_positive_repeats: int | None = None,
    max_delay_increase: int | None = None,
    max_extra_repeats: int | None = None,
) -> dict[str, Any]:
    """Validate every consecutive pair. Never bridge an invalid point or publish partial results."""
    unknown: dict[str, Any] = dict(verdict="inconclusive", detection="not_run")
    if max_days is not None and (type(max_days) is not int or max_days < 1):
        return dict(unknown, reason="provide a positive maximum age in days")
    if warn_days is not None and (max_days is None or type(warn_days) is not int or warn_days < 0):
        return dict(unknown, reason="warnings require a maximum age and nonnegative warning days")
    gap_limits = {
        "gap_check": max_gap_seconds,
        "total_gap_check": max_total_gap_seconds,
        "gap_count_check": max_gap_count,
    }
    if any(
        value is not None and (max_days is None or type(value) is not int or value < 0)
        for value in gap_limits.values()
    ):
        return dict(unknown, reason="gap limits require a maximum age and nonnegative integers")
    try:
        relative = specificity._limits(max_delay_increase, max_extra_repeats, None, None)
        limits = specificity._limits(
            None,
            None,
            max_missed_positives,
            max_false_alerts,
            max_delay_seconds,
            max_positive_repeats,
        )
    except ValueError:
        return dict(unknown, reason="alert limits must be nonnegative integers")
    if len(observations) < 2:
        return dict(unknown, reason="provide at least two observations")
    if not 0 <= seed < 2**32:
        return dict(unknown, reason="invalid benchmark seed")
    _, truth, expected = specificity._fixture(seed)
    try:
        roles = specificity._role_limits(max_role_alerts or [], truth)
    except ValueError:
        return dict(unknown, reason="provide one nonnegative limit per selected benign role")
    per_positive = max_delay_seconds is not None or max_positive_repeats is not None

    def checks(export: specificity.Export) -> dict[str, dict[str, Any]]:
        if not per_positive:
            return {}
        # Score the same validated export in memory. Relative comparisons stay independent.
        _, matches = specificity._measure(truth, export, expected)
        detected = specificity._positive_checks(truth, matches, limits)
        return specificity._positive_summary(detected or [], limits)

    revisions: set[str] = set()
    points = []
    last_time = 0
    for index, (stamp, filename) in enumerate(observations, 1):
        if not (
            stamp.isascii()
            and stamp.isdecimal()
            and len(stamp) <= 12
            and last_time < int(stamp) <= now
        ):
            return dict(unknown, point=index, reason="expected increasing past Unix seconds")
        last_time = int(stamp)
        try:
            current, digest = specificity._read_export(Path(filename), "history")
            if current.rule_revision in revisions:
                return dict(unknown, point=index, reason="repeated rule revision")
            revisions.add(current.rule_revision)
            if index == 1:
                first = previous = current
                first_digest = digest
                continue
            step = specificity.compare(truth, expected, previous, current, **relative)
            if index == 2:
                points.append(
                    _point(
                        int(observations[0][0]),
                        first_digest,
                        step["baseline"],
                        limits,
                        checks(first),
                    )
                )
                cumulative = step
            else:
                cumulative = specificity.compare(truth, expected, first, current, **relative)
        except (OSError, ValueError, OverflowError, RecursionError):
            return dict(unknown, point=index, reason="check export completeness, fixture and scope")
        point = _point(last_time, digest, step["candidate"], limits, checks(current))
        point.update(vs_previous=_delta(step), vs_first=_delta(cumulative))
        points.append(point)
        previous = current

    latest = points[-1]
    comparisons = {latest[key]["verdict"] for key in ("vs_previous", "vs_first")}
    worse = "regression" in comparisons
    schema = "replicant-trends-2" if max_days is not None else "replicant-trends-1"
    report: dict[str, Any] = dict(
        schema="replicant-trends-3" if limits else schema,
        scope="Synthetic REP-001 only",
        detection="not_run",
        seed=seed,
        rule=first.rule,
        parser_revision=first.parser_revision,
        telemetry_sha256=truth["telemetry_sha256"],
        observed_from=first.observed_from,
        observed_through=first.observed_through,
        positive_cases=step["candidate"]["positive_cases"],
        benign_entities=step["candidate"]["benign_entities"],
        points=points,
        verdict="regression" if worse else "no_regression",
    )
    if roles:
        report["role_limits"] = roles
        for point in points:
            # Keep the absolute checks separate from the measured comparison verdict.
            measured: dict[str, Any] = dict(false_alerts_by_role=point["false_alerts_by_role"])
            specificity._check_roles(measured, roles, comparison=False)
            checks_by_name = point.setdefault("checks", {})
            for role, check in measured["role_checks"].items():
                checks_by_name[f"role:{role}"] = check
    if limits or roles or relative or max_days is not None:
        report["trend_verdict"] = (
            "inconclusive" if not worse and "inconclusive" in comparisons else report["verdict"]
        )
    if limits or roles:
        report.update(
            limits=limits,
            limits_verdict=_failure_history(points),
        )
        if not worse and report["limits_verdict"] == "fail":
            report["verdict"] = "limits_exceeded"
    if max_days is not None:
        # Keep historical baselines in both comparisons, even after they expire.
        for point in points:
            expiry = expires_at(point["observed_at"], max_days)
            freshness = "current"
            if now >= expiry:
                freshness = "stale"
            elif warn_days is not None and expiry <= now + warn_days * DAY:
                freshness = "expiring"
            point.update(expires_at=expiry, freshness=freshness)
        report.update(
            checked_at=now,
            max_days=max_days,
            warn_days=warn_days,
            freshness=latest["freshness"],
            expires_at=latest["expires_at"],
        )
        gaps = _freshness_gaps(points, now)
        report["freshness_gaps"] = gaps
        # At the first stale second an open interval has no elapsed time yet.
        measurements = {
            "gap_check": gaps["longest_seconds"],
            "total_gap_check": gaps["total_seconds"],
            "gap_count_check": sum(row["seconds"] > 0 for row in gaps["intervals"]),
        }
        for name, maximum in gap_limits.items():
            if maximum is None:
                continue
            value = measurements[name]
            report["schema"] = "replicant-trends-4"
            report[name] = dict(maximum=maximum, observed=value, passed=value <= maximum)
            if value > maximum and report["verdict"] == "no_regression":
                report["verdict"] = "gap_exceeded"
        if latest["freshness"] == "stale":
            report.update(verdict="inconclusive", reason="latest observation expired")
    if per_positive:
        report["schema"] = "replicant-trends-5"
        if report["verdict"] == "no_regression" and report["limits_verdict"] == "inconclusive":
            report.update(verdict="inconclusive", reason="no detected positives at latest point")
    if relative:
        report.update(schema="replicant-trends-6", relative_limits=relative)
        # Missing overlap never cancels a measured failure or changes an expiry.
        if report["verdict"] == "no_regression" and report["trend_verdict"] == "inconclusive":
            report.update(
                verdict="inconclusive", reason="no shared positives in a final comparison"
            )
    if roles:
        report["schema"] = "replicant-trends-7"
    return report


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument(
        "--point",
        action="append",
        nargs=2,
        default=[],
        metavar=("EPOCH", "EXPORT"),
        help="actual observation time in Unix seconds and export, oldest first",
    )
    cli.add_argument(
        "--max-days", type=int, action=Once, help="Maximum age of the latest observation"
    )
    cli.add_argument(
        "--warn-days", type=int, action=Once, help="Flag approaching expiry with --max-days"
    )
    cli.add_argument(
        "--max-total-gap-seconds",
        type=int,
        action=Once,
        help="Maximum total seconds without unexpired evidence, requires --max-days",
    )
    cli.add_argument(
        "--max-gap-count",
        type=int,
        action=Once,
        help="Maximum number of gaps with elapsed time, requires --max-days",
    )
    cli.add_argument(
        "--max-gap-seconds",
        type=int,
        action=Once,
        help="Longest allowed interval without an unexpired observation, requires --max-days",
    )
    cli.add_argument(
        "--max-missed-positives", type=int, action=Once, help="Maximum missed positive cases"
    )
    cli.add_argument(
        "--max-false-alerts", type=int, action=Once, help="Maximum alerts on benign entities"
    )
    cli.add_argument(
        "--max-role-alerts",
        action="append",
        nargs=2,
        metavar=("ROLE", "COUNT"),
        help="Maximum alerts per revision for a benign role. Repeat for distinct roles.",
    )
    cli.add_argument(
        "--max-delay-seconds",
        type=int,
        action=Once,
        help="Maximum seconds from eligibility to first alert per detected positive",
    )
    cli.add_argument(
        "--max-positive-repeats",
        type=int,
        action=Once,
        help="Maximum additional alerts per detected positive",
    )
    cli.add_argument(
        "--max-delay-increase",
        type=int,
        action=Once,
        help="Maximum first-alert delay increase in seconds per shared positive",
    )
    cli.add_argument(
        "--max-extra-repeats",
        type=int,
        action=Once,
        help="Maximum increase in repeat alerts per shared positive",
    )
    args = cli.parse_args()
    if getattr(args, "repeated", False):
        result = dict(
            verdict="inconclusive", detection="not_run", reason="provide each policy option once"
        )
    else:
        result = trends(
            args.seed,
            args.point,
            int(time.time()),
            max_days=args.max_days,
            warn_days=args.warn_days,
            max_gap_seconds=args.max_gap_seconds,
            max_total_gap_seconds=args.max_total_gap_seconds,
            max_gap_count=args.max_gap_count,
            max_missed_positives=args.max_missed_positives,
            max_false_alerts=args.max_false_alerts,
            max_role_alerts=args.max_role_alerts,
            max_delay_seconds=args.max_delay_seconds,
            max_positive_repeats=args.max_positive_repeats,
            max_delay_increase=args.max_delay_increase,
            max_extra_repeats=args.max_extra_repeats,
        )
    print(json.dumps(result, indent=2))
    return {
        "no_regression": 0,
        "regression": 1,
        "limits_exceeded": 1,
        "gap_exceeded": 1,
        "inconclusive": 2,
    }[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
