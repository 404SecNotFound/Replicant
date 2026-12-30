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
"""Check two revisions of the same scenario rule across all three vendor profiles."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from replicant.evidence.pack import plan_digest
from tools import scenario_alerts, scenario_check
from tools.review_inputs import Once


def _ages(args: argparse.Namespace, now: int) -> dict[str, dict[str, Any]]:
    days, limit = args.max_days, args.max_skew_seconds
    if days is None and limit is None and not args.observed_at:
        return {}
    if days is None or days < 1 or (limit is not None and limit < 0):
        raise ValueError("invalid age policy")
    ages = {}
    for vendor, *values in args.observed_at:
        if (
            vendor not in VENDORS
            or vendor in ages
            or any(not v.isascii() or not v.isdecimal() or len(v) > 19 for v in values)
        ):
            raise ValueError("invalid profile or timestamps")
        ages[vendor] = scenario_alerts.observation_age(list(map(int, values)), days, now)
    if set(ages) != set(VENDORS):
        raise ValueError("missing profile")
    return ages


def _apply_age(result: dict[str, Any], ages: dict[str, dict[str, Any]], limit: int | None) -> None:
    """Preserve measured failures when the evidence is stale or too far apart."""
    oldest = min(ages.values(), key=lambda a: a["expires_at"])
    expiry = oldest["expires_at"]
    stale = []
    first = {}
    stamps: list[int] = []
    for vendor, row in result["profiles"].items():
        age = ages[vendor]
        row.update(age=age, measured_verdict=row["verdict"])
        if age["status"] == "stale":
            stale.append(vendor)
            if row["verdict"] == "no_regression":
                row["verdict"] = "inconclusive"
        inputs = age["inputs"]
        stamps.extend(record["observed_at"] for record in inputs.values())
        if age["expires_at"] == expiry:
            first[vendor] = [k for k, record in inputs.items() if record["expires_at"] == expiry]
    skew = max(stamps) - min(stamps)
    status = "stale" if stale else "current"
    if not stale and limit is not None and skew > limit:
        status = "skew_exceeded"
    result.update(
        measured_verdict=result["verdict"],
        stale_profiles=stale,
        age=dict(
            as_of=oldest["as_of"],
            max_days=oldest["max_days"],
            expires_at=expiry,
            expires_first=first,
            skew_seconds=skew,
            max_skew_seconds=limit,
            status=status,
        ),
    )
    if status != "current" and result["verdict"] == "pass":
        result["verdict"] = "inconclusive"


def _benign_support(by_vendor: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Align source lines only after all three parses match the same plan."""
    grouped: dict[tuple[int, str, str], dict[str, Any]] = {}
    for vendor, citations in by_vendor.items():
        for item in citations:
            key = item["line"], item["stage"], item["kind"]
            if key not in grouped:
                grouped[key] = dict(
                    line=item["line"],
                    stage=item["stage"],
                    kind=item["kind"],
                    baseline={},
                    candidate={},
                    increased_on=[],
                    decreased_on=[],
                )
            row = grouped[key]
            for side in ("baseline", "candidate"):
                if item[side]:
                    row[side][vendor] = item[side]
            if item["delta"] > 0:
                row["increased_on"].append(vendor)
            elif item["delta"] < 0:
                row["decreased_on"].append(vendor)
    # Sort by affected profiles, so repeats on one profile cannot inflate reach.
    return sorted(grouped.values(), key=lambda r: (-len(r["candidate"]), r["line"], r["kind"]))


def review(args: argparse.Namespace) -> dict[str, Any]:
    result: dict[str, Any] = dict(
        scope="Synthetic scenario alerts only",
        delivery="not_run",
        detection="not_run",
        scenario=args.scenario,
        seed=args.seed,
        verdict="inconclusive",
    )
    increase = getattr(args, "max_delay_increase", None)
    profiles = {vendor: files for vendor, *files in args.profile}
    if (
        getattr(args, "repeated", False)
        or not 0 <= args.seed < 2**32
        or (args.max_delay_seconds is not None and args.max_delay_seconds < 0)
        or (increase is not None and increase < 0)
        or len(args.profile) != len(VENDORS)
        or set(profiles) != set(VENDORS)
    ):
        return dict(
            result,
            reason="Supply one input set per profile, one seed and each limit once.",
        )

    try:
        ages = _ages(args, int(time.time()))
    except ValueError:
        return dict(
            result,
            reason="Check observation times for all profiles, positive age and nonnegative skew.",
        )

    rows = {}
    trace = getattr(args, "trace_benign", False)
    support = {}
    identity = None
    current: str | None = None
    try:
        plan = scenario_alerts._plan(args.scenario, args.seed)
        expected = plan_digest(plan.events)
        for vendor in VENDORS:
            current = vendor
            parsed, baseline, candidate = map(Path, profiles[vendor])
            report = scenario_check.check(vendor, args.seed, None, parsed, args.scenario)
            if report["verdict"] != "pass" or report["plan_sha256"] != expected:
                return dict(result, vendor=vendor, reason="Check parsed rows and scenario plan.")
            pair = scenario_alerts.read_pair([baseline, candidate])
            revision = (
                pair.baseline.rule,
                pair.baseline.rule_revision,
                pair.candidate.rule_revision,
                pair.baseline.observed_from,
                pair.baseline.observed_through,
            )
            if identity is not None and identity != revision:
                return dict(
                    result,
                    vendor=vendor,
                    reason="Rule, revision order or query bounds differ across profiles.",
                )
            identity = revision
            comparison = scenario_alerts.compare_pair(
                plan,
                report["export_sha256"],
                pair,
                strict=True,
                max_delay=args.max_delay_seconds,
                max_delay_increase=increase,
            )
            if trace:
                support[vendor] = comparison["benign_support"]
            rows[vendor] = dict(
                parsed_sha256=report["export_sha256"],
                telemetry_sha256=report["telemetry_sha256"],
                export_sha256=pair.export_sha256,
                baseline=comparison["baseline"],
                candidate=comparison["candidate"],
                delay_delta_seconds=comparison["delay_delta_seconds"],
                regressions=comparison["regressions"],
                verdict=comparison["verdict"],
            )
            if increase is not None:
                rows[vendor]["delay_increase_check"] = comparison["delay_increase_check"]
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return dict(
            result, vendor=current, reason="Check inputs, attribution, query coverage and delay."
        )

    if trace:
        result["benign_support"] = _benign_support(support)
    unmeasured = []
    if increase is not None:
        unmeasured = [
            vendor for vendor, row in rows.items() if row["delay_increase_check"]["passed"] is None
        ]
        result["unmeasured_delay_profiles"] = unmeasured
    failed = [vendor for vendor, row in rows.items() if row["regressions"]]
    result.update(
        plan_sha256=expected,
        profiles=rows,
        max_delay_seconds=args.max_delay_seconds,
        clean_profiles=sum(row["candidate"]["clean"] for row in rows.values()),
        failed_profiles=failed,
        verdict="fail" if failed else "inconclusive" if unmeasured else "pass",
    )
    if ages:
        _apply_age(result, ages, args.max_skew_seconds)
    return result


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--scenario", choices=("SCEN-004", "SCEN-005"), required=True, action=Once)
    cli.add_argument("--seed", type=int, default=1337, action=Once)
    cli.add_argument(
        "--trace-benign",
        action="store_true",
        help="Show which profiles cited each benign source line in each revision",
    )
    cli.add_argument(
        "--max-delay-increase",
        type=int,
        action=Once,
        help="Maximum first complete alert slowdown in synthetic seconds on each profile",
    )
    cli.add_argument("--max-delay-seconds", type=int, action=Once)
    cli.add_argument("--max-days", type=int, action=Once, help="Maximum age of every saved input")
    cli.add_argument(
        "--max-skew-seconds",
        type=int,
        action=Once,
        help="Maximum span across all nine observation times",
    )
    cli.add_argument(
        "--observed-at",
        nargs=4,
        action="append",
        default=[],
        metavar=("VENDOR", "PARSED", "BASELINE", "CANDIDATE"),
        help="Unix seconds for each profile's three observations. Requires --max-days",
    )
    cli.add_argument(
        "--profile",
        nargs=4,
        metavar=("VENDOR", "PARSED", "BASELINE", "CANDIDATE"),
        action="append",
        required=True,
    )
    report = review(cli.parse_args())
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
