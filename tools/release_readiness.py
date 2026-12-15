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
    old = parser_check.check(pack, before)
    new = parser_check.check(pack, after)
    if (
        old["parser"] != new["parser"]
        or old["parser_revision"] == new["parser_revision"]
        or old["telemetry_sha256"] != new["telemetry_sha256"]
        or old["plan_sha256"] != new["plan_sha256"]
    ):
        raise ValueError("incompatible parser exports")
    # When both revisions fail, aggregate counts cannot establish a relative change.
    regression = None if old["verdict"] == new["verdict"] == "fail" else new["verdict"] == "fail"
    return dict(
        name=new["parser"],
        baseline_revision=old["parser_revision"],
        candidate_revision=new["parser_revision"],
        telemetry_sha256=new["telemetry_sha256"],
        export_sha256=dict(baseline=old["export_sha256"], candidate=new["export_sha256"]),
        expected=new["expected"],
        baseline_matched=old["matched"],
        matched=new["matched"],
        regression=regression,
        verdict=new["verdict"],
        missing_rows=len(new["missing_lines"]),
        duplicate_rows=len(new["duplicate_lines"]),
        field_faults={k: v for k, v in new["fields"].items() if v["missing"] or v["changed"]},
    )


def _rules(seed: int, before: Path, after: Path) -> dict[str, Any]:
    _, truth, expected = specificity._fixture(seed)
    comparison = specificity._comparison(truth, expected, before, after)
    if comparison["verdict"] == "inconclusive":
        raise ValueError("incompatible rule exports")
    old, new = comparison["baseline"], comparison["candidate"]
    return dict(
        name=new["rule"],
        baseline_revision=old["rule_revision"],
        candidate_revision=new["rule_revision"],
        parser_revision=new["parser_revision"],
        telemetry_sha256=new["telemetry_sha256"],
        export_sha256=comparison["export_sha256"],
        regression=comparison["verdict"] == "regression",
        positive_cases=new["positive_cases"],
        missed_positives=len(new["missed_positive_cases"]),
        benign_entities=new["benign_entities"],
        false_alerts=new["false_alerts"],
        false_alerts_by_role=new["false_alerts_by_role"],
        new_misses=sum(c["change"] == "missed_positive" for c in comparison["changes"]),
        noisier_entities=sum(c["change"] == "more_false_alerts" for c in comparison["changes"]),
    )


def review(args: argparse.Namespace, now: int) -> dict[str, Any]:
    failed: list[str] = []
    gaps: dict[str, str] = {}
    limits = dict(missed_positives=args.max_missed_positives, false_alerts=args.max_false_alerts)
    required = sorted(set(REQUIRED).union(args.require_check))
    report: dict[str, Any] = dict(
        schema="replicant-readiness-1",
        scope="Offline FortiGate REP-001 only",
        seed=args.seed,
        as_of=now,
        max_days=args.max_days,
        observed_at=args.observed_at,
        limits=limits,
        required_checks=required,
        detection="not_run",
        delivery="not_run",
        failed=failed,
        untested=gaps,
    )
    if args.max_days < 1 or min(limits.values()) < 0 or not 0 <= args.seed < 2**32:
        gaps["policy"] = "check seed, maximum age and nonnegative limits"
        return dict(report, verdict="inconclusive")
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
    except INPUT_ERRORS:
        gaps["plan"] = "check the plan pack, vendor, technique, preset and seed"

    # Synthetic event timestamps and file mtimes cannot date a parser or rule observation.
    observed = args.observed_at
    if not observed or not 0 < observed <= now or now - observed > args.max_days * 86400:
        gaps["freshness"] = "supply fresh exports and their oldest observation time"
    if not args.parser or "plan" in gaps or "plan" in failed or "freshness" in gaps:
        gaps["parser"] = "requires a current passing plan and two current parser exports"
    else:
        try:
            parser = _parser(args.pack, *args.parser)
            report["parser"] = parser
            if parser["verdict"] == "fail":
                failed.append("parser")
            if parser["regression"] is None:
                gaps["parser_regression"] = "both revisions failed, inspect individual lines"
        except INPUT_ERRORS:
            gaps["parser"] = "check complete exports, parser revisions and plan input digest"

    if not args.rules or "freshness" in gaps:
        gaps["rules"] = "requires two current rule exports"
    else:
        try:
            rules = _rules(args.seed, *args.rules)
            report["rules"] = rules
            if rules["regression"]:
                failed.append("rule_regression")
            failed.extend(name for name, limit in limits.items() if rules[name] > limit)
            if (
                "parser" in report
                and report["parser"]["candidate_revision"] != rules["parser_revision"]
            ):
                gaps["parser_revision"] = "rule exports must use the candidate parser revision"
        except INPUT_ERRORS:
            gaps["rules"] = "check fixture seed, parsed rows, query windows and rule revisions"

    report["verdict"] = "blocked" if failed else "inconclusive" if gaps else "offline_pass"
    return report


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pack", type=Path, help="unpacked REP-001 plan directory")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--parser", type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    cli.add_argument("--rules", type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    cli.add_argument("--observed-at", type=int, help="oldest export observation in Unix seconds")
    cli.add_argument("--max-days", type=int, default=30)
    cli.add_argument("--max-missed-positives", type=int, default=0)
    cli.add_argument("--max-false-alerts", type=int, default=0)
    cli.add_argument(
        "--require-check", action="append", default=[], help="additional plan check ID"
    )
    report = review(cli.parse_args(), int(time.time()))
    print(json.dumps(report, indent=2))
    return {"offline_pass": 0, "blocked": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
