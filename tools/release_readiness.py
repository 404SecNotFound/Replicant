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
"""Review an offline FortiGate REP-001 candidate. No collector or deployed rule is tested."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from replicant.core.models import load_catalog
from replicant.evidence.replay import read_recipe
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.verdict import ValidationResult
from tools import coverage_snapshot, parser_check, specificity
from tools.evidence_json import load_evidence
from tools.plan_evidence import MissingPlanChecks
from tools.review_inputs import Once, export_age

REQUIRED = ("negative-control", "observation-window", "axis:cadence", "control-separated")
INPUT_ERRORS = (ValueError, OSError, TypeError, KeyError, OverflowError, RecursionError)


def _plan(pack: Path, seed: int, now: int, days: int, required: list[str]) -> dict[str, Any]:
    if not coverage_snapshot.RUN.fullmatch(pack.name):
        raise ValueError("invalid run ID")
    row = coverage_snapshot._run(pack, load_catalog(TECHNIQUE_CATALOG), "fortigate", now, days)
    if not row or (row["technique"], row["tier"], row["seed"]) != ("REP-001", "plan", seed):
        raise ValueError("wrong validation scope")
    if row["stale"]:
        return row
    recipe = read_recipe(pack / "replay.json")
    if recipe.controls != "both" or recipe.duration is not None or recipe.param_overrides:
        raise ValueError("requires both controls and a full preset")
    result = ValidationResult.model_validate(load_evidence((pack / "result.json").read_bytes()))
    statuses = {c.id: c.status for c in result.checks}
    row["checks"] = {key: statuses.get(key, "not_run") for key in required}
    return row


def _parser(pack: Path, before: Path, after: Path) -> dict[str, Any]:
    """Measure both revisions against the plan, never accept a saved verdict."""
    comparison = parser_check.check(pack, after, baseline=before)
    old, new = comparison["baseline"], comparison["candidate"]
    changes = comparison["changes"]
    return dict(
        name=comparison["parser"],
        baseline_revision=old["parser_revision"],
        candidate_revision=new["parser_revision"],
        telemetry_sha256=comparison["telemetry_sha256"],
        export_sha256=dict(baseline=old["export_sha256"], candidate=new["export_sha256"]),
        expected=new["expected"],
        baseline_matched=old["matched"],
        matched=new["matched"],
        regression=comparison["regression"],
        change_counts={kind: len(rows) for kind, rows in changes.items()},
        first_changes={kind: rows[0] for kind, rows in changes.items() if rows},
        verdict=new["verdict"],
        missing_rows=len(new["missing_lines"]),
        duplicate_rows=len(new["duplicate_lines"]),
        field_faults={k: v for k, v in new["fields"].items() if v["missing"] or v["changed"]},
    )


def _rules(
    fixture: tuple[bytes, dict[str, Any], list[specificity.Event]],
    before: Path,
    after: Path,
    *,
    limits: dict[str, int],
    roles: dict[str, int],
) -> dict[str, Any]:
    _, truth, expected = fixture
    comparison = specificity._comparison(
        truth, expected, before, after, **{f"max_{k}": v for k, v in limits.items()}
    )
    # A valid pair with no candidate detections still has measurable miss and noise counts.
    if "candidate" not in comparison:
        raise ValueError("incompatible rule exports")
    old, new = comparison["baseline"], comparison["candidate"]
    changes = comparison["changes"]
    new_misses = sum(c["change"] == "missed_positive" for c in changes)
    noisier = sum(c["change"] == "more_false_alerts" for c in changes)
    result: dict[str, Any] = dict(
        name=new["rule"],
        baseline_revision=old["rule_revision"],
        candidate_revision=new["rule_revision"],
        parser_revision=new["parser_revision"],
        telemetry_sha256=new["telemetry_sha256"],
        export_sha256=comparison["export_sha256"],
        regression=bool(new_misses or noisier),
        positive_cases=new["positive_cases"],
        missed_positives=len(new["missed_positive_cases"]),
        benign_entities=new["benign_entities"],
        false_alerts=new["false_alerts"],
        false_alerts_by_role=new["false_alerts_by_role"],
        new_misses=new_misses,
        noisier_entities=noisier,
    )
    if roles:
        specificity._check_roles(comparison, roles, comparison=True)
        result["role_checks"] = comparison["role_checks"]
    if "positive_checks" in comparison:
        result["positive_checks"] = specificity._positive_summary(
            comparison["positive_checks"], comparison["limits"]
        )
    if "delay_increase" in limits or "extra_repeats" in limits:
        result["relative_checks"] = specificity.relative_summary(comparison)
    return result


def _export_skew(times: dict[str, int], maximum: int) -> dict[str, Any]:
    """Only four valid export dates can establish the span of a comparison."""
    if len(times) != 4:
        return dict(
            max_skew_seconds=maximum, skew_seconds=None, earliest=[], latest=[], within_limit=None
        )
    first, last = min(times.values()), max(times.values())
    return dict(
        max_skew_seconds=maximum,
        skew_seconds=last - first,
        earliest=[name for name, stamp in times.items() if stamp == first],
        latest=[name for name, stamp in times.items() if stamp == last],
        within_limit=last - first <= maximum,
    )


def _release_window(report: dict[str, Any], times: dict[str, int], through: int) -> dict[str, Any]:
    """Check the inclusive release second without advancing the evidence review clock."""
    ended = report.get("plan", {}).get("ended")
    if ended is not None and ended <= report["as_of"]:
        times = {"plan": ended, **times}
    refresh = []
    for name, stamp in sorted(times.items(), key=lambda entry: entry[1]):
        expiry = coverage_snapshot.expires_at(stamp, report["max_days"])
        if expiry <= through:
            refresh.append(
                dict(input=name, expires_at=expiry, short_by_seconds=through - expiry + 1)
            )
    unverified = [key for key in ("plan", "parser", "rules") if key in report["untested"]]
    return dict(
        valid_through=through,
        refresh=refresh,
        unverified=unverified,
        covered=None if unverified else not refresh,
    )


def review(args: argparse.Namespace, now: int) -> dict[str, Any]:
    failed: list[str] = []
    gaps: dict[str, str] = {}
    limits = dict(missed_positives=args.max_missed_positives, false_alerts=args.max_false_alerts)
    positive_limits = {
        key: value
        for key in ("delay_seconds", "positive_repeats", "delay_increase", "extra_repeats")
        if (value := getattr(args, f"max_{key}", None)) is not None
    }
    required = sorted(set(REQUIRED).union(args.require_check))
    # Earlier callers pass a single Unix timestamp in the namespace.
    observations: list[int] = (
        [args.observed_at] if isinstance(args.observed_at, int) else args.observed_at or []
    )
    observed = min(observations, default=None)
    report: dict[str, Any] = dict(
        schema="replicant-readiness-1",
        scope="Offline FortiGate REP-001 only",
        seed=args.seed,
        as_of=now,
        max_days=args.max_days,
        observed_at=observed,
        expires_at=None,
        expires_first=[],
        limits=limits | positive_limits,
        required_checks=required,
        detection="not_run",
        delivery="not_run",
        failed=failed,
        untested=gaps,
    )
    pairs = {
        "parser": getattr(args, "parser_observed_at", None),
        "rules": getattr(args, "rules_observed_at", None),
    }
    separate = any(pair is not None for pair in pairs.values())
    if getattr(args, "repeated", False) or (separate and observations):
        gaps["policy"] = "supply each option once and use one observation time format"
        return dict(report, verdict="inconclusive")
    through = getattr(args, "valid_through", None)
    if through is not None and (type(through) is not int or through < now):
        gaps["policy"] = "use a release deadline at or after the current Unix second"
        return dict(report, verdict="inconclusive")
    max_skew = getattr(args, "max_skew_seconds", None)
    if max_skew is not None and (max_skew < 0 or not separate):
        gaps["policy"] = "a nonnegative skew limit requires individual export times"
        return dict(report, verdict="inconclusive")
    if args.max_days < 1 or min(report["limits"].values()) < 0 or not 0 <= args.seed < 2**32:
        gaps["policy"] = "check seed, maximum age and nonnegative limits"
        return dict(report, verdict="inconclusive")
    fixture = None
    roles: dict[str, int] = {}
    if options := getattr(args, "max_role_alerts", None):
        try:
            fixture = specificity._fixture(args.seed)
            roles = specificity._role_limits(options, fixture[1])
        except INPUT_ERRORS:
            gaps["policy"] = "use each benign role once with a nonnegative integer maximum"
            return dict(report, verdict="inconclusive")
        report["role_limits"] = roles
    try:
        plan = _plan(args.pack, args.seed, now, args.max_days, required)
        report["plan"] = plan
        if plan["stale"]:
            gaps["plan"] = "refresh stale plan evidence"
        else:
            if plan["generated"] != "pass":
                failed.append("plan")
            for key, status in plan["checks"].items():
                if status == "not_run":
                    gaps["check:" + key] = "required measurement unavailable"
    except MissingPlanChecks as exc:
        gaps["plan"] = "missing plan measurements, regenerate the pack"
        missing = sorted(exc.missing.intersection(required))
        report["plan"] = {"checks": {key: "not_run" for key in missing}}
        for key in missing:
            gaps["check:" + key] = "required measurement unavailable"
    except INPUT_ERRORS:
        gaps["plan"] = "check the plan pack, vendor, technique, preset and seed"

    # Synthetic event timestamps and file mtimes cannot date a parser or rule observation.
    unavailable: set[str] = set()
    times: dict[str, int] = {}
    if separate:
        freshness = {}
        for group, stamps in pairs.items():
            for role, stamp in zip(("baseline", "candidate"), stamps or (None, None), strict=True):
                name = f"{group}_{role}"
                item = export_age(stamp, now, args.max_days)
                freshness[name] = item
                if item["expires_at"] is not None:
                    times[name] = item["observed_at"]
                if item["status"] != "current":
                    gaps[name] = "supply a current export and its actual observation time"
                    unavailable.add(group)
        report.update(
            schema="replicant-readiness-2",
            export_freshness=freshness,
            observed_at=min(times.values()) if len(times) == 4 else None,
        )
        if max_skew is not None:
            skew = _export_skew(times, max_skew)
            report["export_skew"] = skew
            if skew["within_limit"] is None:
                gaps["export_skew"] = "supply four valid observation times"
            elif not skew["within_limit"]:
                gaps["export_skew"] = "repeat observations within the requested time span"
    else:
        shared = export_age(observed, now, args.max_days)
        if shared["expires_at"] is not None and max(observations) <= now:
            times["exports"] = shared["observed_at"]
        if not times or shared["status"] != "current":
            gaps["freshness"] = "supply fresh exports and their oldest observation time"
            unavailable.update(pairs)

    if not args.parser or "plan" in gaps or "plan" in failed or "parser" in unavailable:
        gaps["parser"] = "requires a current passing plan and two current parser exports"
    else:
        try:
            parser = _parser(args.pack, *args.parser)
            report["parser"] = parser
            if parser["verdict"] == "fail":
                failed.append("parser")
        except INPUT_ERRORS:
            gaps["parser"] = "check complete exports, parser revisions and plan input digest"

    if not args.rules or "rules" in unavailable:
        gaps["rules"] = "requires two current rule exports"
    else:
        try:
            rules = _rules(
                fixture or specificity._fixture(args.seed),
                *args.rules,
                limits=positive_limits,
                roles=roles,
            )
            report["rules"] = rules
            if rules["regression"]:
                failed.append("rule_regression")
            failed.extend(name for name, limit in limits.items() if rules[name] > limit)
            for role, check in rules.get("role_checks", {}).items():
                if not check["passed"]:
                    failed.append(f"role:{role}")
            for name, check in rules.get("positive_checks", {}).items():
                if check["passed"] is None:
                    gaps[name] = "no candidate positive alerts to measure"
                elif not check["passed"]:
                    failed.append(name)
            for name, check in rules.get("relative_checks", {}).items():
                if check["passed"] is None:
                    gaps[name] = "no shared positive alerts to compare"
                elif not check["passed"]:
                    failed.append(name)
            if (
                "parser" in report
                and report["parser"]["candidate_revision"] != rules["parser_revision"]
            ):
                gaps["parser_revision"] = "rule exports must use the candidate parser revision"
        except INPUT_ERRORS:
            gaps["rules"] = "check fixture seed, parsed rows, query windows and rule revisions"

    if through is not None:
        window = _release_window(report, times, through)
        report["release_window"] = window
        if window["refresh"]:
            gaps["release_window"] = "refresh the listed evidence before the planned release"

    report["verdict"] = "blocked" if failed else "inconclusive" if gaps else "offline_pass"
    if report["verdict"] == "offline_pass":
        # The last second of the selected age limit is still current.
        times = {"plan": report["plan"]["ended"], **times}
        earliest = min(times.values())
        report["expires_at"] = coverage_snapshot.expires_at(earliest, args.max_days)
        report["expires_first"] = [
            name for name, timestamp in times.items() if timestamp == earliest
        ]
    return report


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pack", type=Path, help="unpacked REP-001 plan directory")
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument("--parser", action=Once, type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    cli.add_argument("--rules", action=Once, type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    cli.add_argument(
        "--observed-at",
        type=int,
        action="append",
        help="Export observation in Unix seconds. Repeat for multiple times or supply the oldest.",
    )
    for pair in ("parser", "rules"):
        cli.add_argument(
            f"--{pair}-observed-at",
            type=int,
            nargs=2,
            action=Once,
            metavar=("BASELINE", "CANDIDATE"),
            help=f"Actual {pair} observation times in Unix seconds, in export order",
        )
    cli.add_argument("--max-days", action=Once, type=int, default=30)
    cli.add_argument(
        "--valid-through",
        action=Once,
        type=int,
        metavar="EPOCH",
        help="Require plan and export evidence to remain current through this Unix second",
    )
    cli.add_argument(
        "--max-skew-seconds",
        action=Once,
        type=int,
        help="Maximum span across the four individually dated parser and rule observations",
    )
    cli.add_argument("--max-missed-positives", action=Once, type=int, default=0)
    cli.add_argument("--max-false-alerts", action=Once, type=int, default=0)
    cli.add_argument(
        "--max-role-alerts",
        action="append",
        nargs=2,
        metavar=("ROLE", "MAXIMUM"),
        help="Maximum candidate false alerts per benign fixture role. Repeat for distinct roles.",
    )
    cli.add_argument(
        "--max-delay-seconds",
        action=Once,
        type=int,
        help="Maximum seconds from eligibility to first alert per detected positive",
    )
    cli.add_argument(
        "--max-positive-repeats",
        action=Once,
        type=int,
        help="Maximum additional alerts per detected positive",
    )
    cli.add_argument(
        "--max-delay-increase",
        action=Once,
        type=int,
        help="Maximum increase in first-alert delay (seconds) on each shared positive",
    )
    cli.add_argument(
        "--max-extra-repeats",
        action=Once,
        type=int,
        help="Maximum increase in repeat alerts on each shared positive",
    )
    cli.add_argument(
        "--require-check", action="append", default=[], help="additional plan check ID"
    )
    report = review(cli.parse_args(), int(time.time()))
    print(json.dumps(report, indent=2))
    return {"offline_pass": 0, "blocked": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
