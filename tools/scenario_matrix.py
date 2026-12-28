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
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from replicant.evidence.pack import plan_digest
from tools import scenario_alerts, scenario_check
from tools.review_inputs import Once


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
            reason="Supply one input set per profile, one seed and an optional nonnegative delay.",
        )

    rows = {}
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

    unmeasured = []
    if increase is not None:
        unmeasured = [
            vendor for vendor, row in rows.items() if row["delay_increase_check"]["passed"] is None
        ]
        result["unmeasured_delay_profiles"] = unmeasured
    failed = [vendor for vendor, row in rows.items() if row["regressions"]]
    return dict(
        result,
        plan_sha256=expected,
        profiles=rows,
        max_delay_seconds=args.max_delay_seconds,
        clean_profiles=sum(row["candidate"]["clean"] for row in rows.values()),
        failed_profiles=failed,
        verdict="fail" if failed else "inconclusive" if unmeasured else "pass",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--scenario", choices=("SCEN-004", "SCEN-005"), required=True, action=Once)
    cli.add_argument("--seed", type=int, default=1337, action=Once)
    cli.add_argument(
        "--max-delay-increase",
        type=int,
        action=Once,
        help="Maximum first complete alert slowdown in synthetic seconds on each profile",
    )
    cli.add_argument("--max-delay-seconds", type=int, action=Once)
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
