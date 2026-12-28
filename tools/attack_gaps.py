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
"""Prioritize missing offline checks across catalog ATT&CK mappings for a single preset."""

from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Literal

import yaml

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import DAY, RUN, expires_at, latest_run, snapshot
from tools.regression import Case, Suite
from tools.review_inputs import Once, evidence_inputs

ACTIONS = {
    "failed": "inspect failed measurement",
    "stale": "review drift and repeat stale measurement",
    "missing_plan": "validate plan",
    "missing_receipt": "validate local receipt",
    "expiring": "repeat local receipt before expiry",
    "current": "review field and transferability limits",
}


def _measurement(runs: list[dict[str, Any]], key: str) -> dict[str, Any]:
    if not runs:
        return dict(status="not_run")
    row = latest_run(runs, key)
    if row["stale"]:
        return dict(status="stale", run=row["run"], ended=row["ended"], reasons=row["stale"])
    return dict(status=row[key], run=row["run"], ended=row["ended"])


def _priority(plan: str, receipt: str) -> str:
    if any(s.startswith("fail") for s in (plan, receipt)):
        return "failed"
    if "stale" in (plan, receipt):
        return "stale"
    if plan != "pass":
        return "missing_plan"
    return "current" if receipt == "pass" else "missing_receipt"


def _focus_check(
    report: dict[str, Any], focus: set[str], runs: list[dict[str, Any]], minimum: int | None = None
) -> dict[str, Any]:
    """Require a current local pair for the union of exact catalog matches."""
    matches: dict[str, list[str]] = {key: [] for key in sorted(focus)}
    gaps = {}
    current = {}
    shortfalls = []
    for row in report["entries"]:
        if not row["focus"]:
            continue
        entry = row["technique"]
        for key in row["focus"]:
            matches[key].append(entry)
        if row["priority"] in ("current", "expiring"):
            ended = min(row["plan"]["ended"], row["receipt"]["ended"])
            deadline = expires_at(ended, report["max_days"])
            current[entry] = deadline
            remaining = deadline - report["as_of"]
            if minimum is not None and remaining < minimum:
                shortfalls.append(
                    dict(
                        technique=entry,
                        expires_at=deadline,
                        seconds_remaining=remaining,
                        short_by_seconds=minimum - remaining,
                        expires_first=[
                            key for key in ("plan", "receipt") if row[key]["ended"] == ended
                        ],
                    )
                )
        else:
            gaps[entry] = row["priority"]

    # A suspect clock or unverifiable identity prevents a reliable selection.
    uncertain = sorted(
        row["run"] for row in runs if row["reason"] not in (None, "nonstandard validation settings")
    )
    if report["invalid"] or report["unmapped"] or uncertain:
        verdict = "inconclusive"
    elif gaps or shortfalls:
        verdict = "action_required"
    else:
        verdict = "current"
    decision: dict[str, Any] = dict(
        verdict=verdict,
        matches={key: sorted(ids) for key, ids in matches.items()},
        current=sorted(current),
        gaps=gaps,
        uncertain_runs=uncertain,
        expires_at=min(current.values()) if verdict == "current" else None,
    )
    if minimum is not None:
        decision["minimum_remaining_seconds"] = minimum
        if verdict != "inconclusive":
            decision["shortfalls"] = sorted(
                shortfalls, key=lambda item: (item["expires_at"], item["technique"])
            )
    return decision


def report(args: argparse.Namespace, now: int) -> dict[str, Any]:
    focus = set(args.focus)
    require_focus = getattr(args, "require_current_focus", False)
    minimum = getattr(args, "min_remaining_seconds", None)
    if minimum is not None and (not require_focus or minimum < 0):
        raise ValueError("a nonnegative remaining time requires a focus check")
    if require_focus and (not focus or args.write_suite):
        raise ValueError("a focus check requires IDs and cannot export a suite")
    if args.warn_days is not None and args.warn_days < 0:
        raise ValueError("invalid warning period")
    if args.seed < 0 or any(
        not re.fullmatch(r"T(?:A[0-9]{4}|[0-9]{4}(?:\.[0-9]{3})?)", key) for key in focus
    ):
        raise ValueError("invalid preset or ATT&CK identifier")
    data = snapshot(
        args.directory,
        args.vendor,
        now,
        args.max_days,
        details=True,
        also_from=getattr(args, "also_from", ()),
    )
    catalog = load_catalog(TECHNIQUE_CATALOG)
    settings = Settings(vendor=args.vendor)
    profile = Orchestrator(catalog, settings).profile
    ids = {t.id for t in catalog.techniques}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    outside = []
    for row in data["runs"]:
        if (
            row["technique"] not in ids
            or row["seed"] != args.seed
            or row["intensity"] != args.intensity
            or row["transport"] not in ("none", args.transport)
            or row["reason"] == "nonstandard validation settings"
        ):
            outside.append(row["run"])
            continue
        grouped[row["technique"]].append(row)

    deadlines: list[int] = []
    entries: list[dict[str, Any]] = []
    tactics: dict[str, Counter[str]] = defaultdict(Counter)
    techniques: dict[str, list[str]] = defaultdict(list)
    for t in catalog.techniques:
        runs = grouped[t.id]
        plan = _measurement(runs, "generated")
        receipt = _measurement([r for r in runs if r["tier"] == "ingest"], "received")
        priority = _priority(plan["status"], receipt["status"])
        timing = {}
        if args.warn_days is not None:
            for measurement in (plan, receipt):
                if measurement["status"] == "pass":
                    measurement["expires_at"] = expires_at(measurement["ended"], args.max_days)
            if priority == "current":
                # One ingest case renews both measurements, even when a newer
                # plan-only run has a different deadline from the receipt.
                deadline = min(plan["expires_at"], receipt["expires_at"])
                deadlines.append(deadline)
                timing["expires_at"] = deadline
                if deadline <= now + args.warn_days * DAY:
                    priority = "expiring"
        tags = sorted({label.split()[0] for label in t.attack.tactics})
        mappings = sorted(set(t.attack.techniques))
        for tag in tags:
            tactics[tag][priority] += 1
        for key in mappings:
            techniques[key].append(t.id)
        gaps = {}
        fields = dict.fromkeys(t.cef_fields_held + t.cef_fields_varied)
        for family, subtype in t.logical_families():
            mapped = profile.detection_fields(fields, log_type=family, subtype=subtype)
            if mapped.unavailable:
                gaps[f"{family}:{subtype}"] = list(mapped.unavailable)
        entries.append(
            dict(
                technique=t.id,
                name=t.name,
                tactics=tags,
                techniques=mappings,
                focus=sorted(focus.intersection(tags + mappings)),
                plan=plan,
                receipt=receipt,
                priority=priority,
                action=ACTIONS[priority],
                field_gaps=gaps,
                transferability=t.transferability,
                limitation=t.transferability_note,
                **timing,
            )
        )
    order = list(ACTIONS)
    entries.sort(
        key=lambda r: (
            order.index(r["priority"]),
            not r["focus"],
            r.get("expires_at", 0),
            r["technique"],
        )
    )
    result: dict[str, Any] = dict(
        schema="replicant-attack-gaps-1",
        detection="not_run",
        scope="Catalog mappings and local measurements only",
        as_of=now,
        vendor=args.vendor,
        seed=args.seed,
        intensity=args.intensity,
        transport=args.transport,
        max_days=args.max_days,
        totals=Counter(r["priority"] for r in entries),
        unmapped=sorted(focus.difference(tactics, techniques)),
        invalid=data["invalid"],
        outside_scope=outside,
        tactics=tactics,
        techniques=techniques,
        entries=entries,
    )
    if args.warn_days is not None:
        result.update(
            schema="replicant-attack-gaps-2",
            warn_days=args.warn_days,
            next_pair_expiry=min(deadlines, default=None),
        )
    if require_focus:
        result["focus_check"] = _focus_check(result, focus, data["runs"], minimum)
    return result


NEXT_CHECK: dict[str, Literal["plan", "ingest"]] = {
    "missing_plan": "plan",
    "missing_receipt": "ingest",
    "expiring": "ingest",
}


def _write_suite(args: argparse.Namespace, data: dict[str, Any]) -> dict[str, Any]:
    """Propose one missing or expiring check per entry. Never rerun an observed failure."""
    if args.only_focus and (not args.focus or data["unmapped"]):
        raise ValueError("invalid focus for export")
    pending = [
        (row["technique"], args.vendor, NEXT_CHECK[row["priority"]])
        for row in data["entries"]
        if row["priority"] in NEXT_CHECK
        and (row["priority"] == "expiring") == args.expiring_only
        and (not args.only_focus or row["focus"])
    ]
    return write_check_suite(args, pending, withheld=bool(data["invalid"]))


def write_check_suite(
    args: argparse.Namespace,
    pending: list[tuple[str, str, Literal["plan", "ingest"]]],
    *,
    withheld: bool,
) -> dict[str, Any]:
    """Write the ordered local checks for one reviewed preset, preserving the originals."""
    path: Path = args.write_suite
    if (
        (args.limit is not None and args.limit < 1)
        or path.exists()
        or path.is_symlink()
        or any(RUN.fullmatch(part) for part in path.resolve().parts)
    ):
        raise ValueError("invalid suite destination or scope")
    if withheld:
        return dict(status="withheld", cases=0)
    if not pending:
        return dict(status="empty", cases=0, remaining=0)

    suite = Suite(
        version=1,
        cases=[
            Case(
                id=f"{technique}-{vendor}",
                technique=technique,
                vendor=vendor,
                seed=args.seed,
                intensity=args.intensity,
                tier=tier,
                transport=args.transport if tier == "ingest" else None,
            )
            for technique, vendor, tier in pending[: args.limit]
        ],
    )
    content = yaml.safe_dump(
        suite.model_dump(exclude_unset=True, exclude_none=True), sort_keys=False
    )
    with path.open("x", encoding="utf-8") as stream:
        stream.write(content)
    return dict(status="written", cases=len(suite.cases), remaining=len(pending) - len(suite.cases))


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    evidence_inputs(cli)
    cli.add_argument("--vendor", action=Once, choices=VENDORS, default="fortigate")
    cli.add_argument("--intensity", action=Once, choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument("--max-days", action=Once, type=int, default=30)
    cli.add_argument(
        "--warn-days",
        action=Once,
        type=int,
        help="Flag passing plan and receipt pairs due within this many days",
    )
    cli.add_argument(
        "--transport",
        choices=("tcp", "udp"),
        action="append",
        help="Transport for receipt review and ingest cases (default tcp)",
    )
    cli.add_argument(
        "--focus", action="append", default=[], help="prioritize a tactic or technique ID"
    )
    cli.add_argument(
        "--require-current-focus",
        action="store_true",
        help="Require current plan and receipt passes for every exact focus match (read only)",
    )
    cli.add_argument(
        "--min-remaining-seconds",
        type=int,
        action=Once,
        help="Minimum time before each pair expires. Requires --require-current-focus.",
    )
    cli.add_argument(
        "--write-suite",
        action=Once,
        type=Path,
        help="new YAML file for missing plan or receipt checks",
    )
    cli.add_argument(
        "--expiring-only",
        action="store_true",
        help="Export only expiring pairs as ingest checks with --write-suite and --warn-days",
    )
    cli.add_argument("--limit", action=Once, type=int, help="maximum number of cases to export")
    cli.add_argument("--only-focus", action="store_true", help="export only exact focus matches")
    args = cli.parse_args()
    try:
        if getattr(args, "repeated", False) or (args.transport and len(args.transport) > 1):
            raise ValueError("ambiguous scope")
        args.transport = args.transport[0] if args.transport else "tcp"
        if args.expiring_only and (args.warn_days is None or not args.write_suite):
            raise ValueError("expiry export needs a warning period and a destination")
        if not args.write_suite and (args.only_focus or args.limit is not None):
            raise ValueError("export option without suite")
        data = report(args, int(time.time()))
        if args.write_suite:
            data["suite"] = _write_suite(args, data)
    except (ValueError, KeyError, OSError, TypeError, OverflowError):
        print(
            json.dumps(
                dict(
                    verdict="inconclusive",
                    detection="not_run",
                    reason="check evidence, age limits, scope, suite options and output path",
                )
            )
        )
        return 2
    print(json.dumps(data, indent=2))
    if args.require_current_focus:
        return {"current": 0, "action_required": 1, "inconclusive": 2}[
            data["focus_check"]["verdict"]
        ]
    return 1 if data["invalid"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
