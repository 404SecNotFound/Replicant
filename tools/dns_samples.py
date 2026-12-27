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
"""Check a DNS draft condition across fresh synthetic plans and local CEF profiles."""

from __future__ import annotations

import argparse
import json
from itertools import product
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import ScenarioPlan
from tools import dns_review, parser_check
from tools.review_inputs import Once


def common_threshold(technique: str, samples: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Intersect passing ranges without pooling traffic or counting vendor copies as plans."""
    if not samples or any("dns_review" not in row for row in samples):
        return None
    if technique == "REP-020":
        values = [row["dns_review"]["minimum_history_seconds"] for row in samples]
        if None in values:
            return None
        minimum = max(values)
        return dict(
            minimum_history_seconds=minimum,
            limiting_samples=[
                dict(
                    seed=row["seed"],
                    intensity=row["intensity"],
                    **(row["dns_review"]["limiting_pair"] or {}),
                )
                for row, value in zip(samples, values, strict=True)
                if value == minimum
            ],
        )
    ranges = [row["dns_review"]["passing_nx_ratio"] for row in samples]
    if None in ranges:
        return None
    lower = max(interval["lower"] for interval in ranges)
    upper = min(interval["upper"] for interval in ranges)
    strict = []
    limiting = []
    for row, interval in zip(samples, ranges, strict=True):
        identity = dict(seed=row["seed"], intensity=row["intensity"])
        if interval["lower"] == lower and not interval["lower_inclusive"]:
            strict.append(identity)
        if interval["upper"] == upper:
            limiting.append(dict(identity, windows=interval["limiting_windows"]))
    if lower > upper or (lower == upper and strict):
        return None
    return dict(
        lower=lower,
        lower_inclusive=not strict,
        upper=upper,
        lower_samples=strict,
        upper_samples=limiting,
    )


def _sample(
    plan: ScenarioPlan, renderers: dict[str, Orchestrator], options: dns_review.Options
) -> dict[str, Any]:
    if not renderers or plan.truncated or not plan.events:
        raise ValueError("incomplete DNS plan")
    keys = parser_check.FIELDS[plan.technique_id]
    profiles: dict[str, dict[str, Any]] = {}
    result: dict[str, Any] = dict(
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        profiles=profiles,
        verdict="fail",
    )
    for vendor, orch in renderers.items():
        lines = (orch.render_line(event) for event in plan.events)
        rows = parser_check._local(lines, orch.profile, vendor, plan.events, keys)
        profiles[vendor] = parser_check._compare(plan.events, rows, keys)
    if any(profile["verdict"] != "pass" for profile in profiles.values()):
        return result
    # All profiles reproduced every required field on the same source lines.
    # Evaluate this shared normalized input once, including rows beyond any archive sample.
    measured = dns_review.evaluate(plan, rows, options)
    return dict(result, dns_review=measured, verdict=measured["verdict"])


def review(args: argparse.Namespace) -> dict[str, Any]:
    seeds = args.seed or [1337]
    levels = args.intensity or ["low"]
    vendors = args.vendor or VENDORS
    if (
        getattr(args, "repeated", False)
        or min(seeds) < 0
        or any(len(items) != len(set(items)) for items in (seeds, levels, vendors))
    ):
        raise ValueError("ambiguous or invalid request")
    options = dns_review.Options(args.min_nx_ratio, args.history_seconds)
    options.validate(args.technique)
    catalog = load_catalog(TECHNIQUE_CATALOG)
    planner = Orchestrator(catalog, Settings())
    renderers = {v: Orchestrator(catalog, Settings(vendor=v)) for v in vendors}
    samples = []
    for seed, intensity in product(seeds, levels):
        plan = planner.build_plan(
            RunRequest(
                technique_id=args.technique,
                intensity=intensity,
                seed=seed,
                controls="both",
                no_send=True,
            )
        )
        samples.append(dict(seed=seed, intensity=intensity, **_sample(plan, renderers, options)))
    common = common_threshold(args.technique, samples)
    passed = common is not None and all(row["verdict"] == "pass" for row in samples)
    return dict(
        schema="replicant-dns-samples-1",
        technique=args.technique,
        controls="both",
        samples=samples,
        common=common,
        verdict="pass" if passed else "fail",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("technique", choices=("REP-016", "REP-020"))
    cli.add_argument(
        "--seed", type=int, action="append", help="Repeat for multiple seeds. Default 1337."
    )
    cli.add_argument(
        "--intensity",
        action="append",
        choices=("low", "medium", "high"),
        help="Repeat for multiple presets. Default low.",
    )
    cli.add_argument(
        "--vendor",
        action="append",
        choices=VENDORS,
        help="Repeat for multiple profiles. Default all.",
    )
    cli.add_argument(
        "--min-nx-ratio",
        type=float,
        action=Once,
        help="Minimum REP-016 NXDOMAIN share. Default 0.25.",
    )
    cli.add_argument(
        "--history-seconds",
        type=int,
        action=Once,
        help="REP-020 lookback in seconds. Default 30 days.",
    )
    args = cli.parse_args()
    try:
        result = review(args)
    except (ValueError, TypeError, KeyError, OverflowError, OSError):
        result = dict(
            verdict="inconclusive", reason="check presets, thresholds and complete DNS inputs"
        )
    print(json.dumps(dict(result, detection="not_run", delivery="not_run"), indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
