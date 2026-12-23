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
"""Suggest targeted validation for stale or expiring local evidence without running any commands."""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import yaml

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import DAY, RUN, expires_at, inventory, latest_run
from tools.regression import Case, Suite
from tools.review_inputs import evidence_inputs


def _failed(row: dict[str, Any]) -> bool:
    return bool(
        row["generated"] != "pass" or (row["tier"] == "ingest" and row["received"] != "pass")
    )


def latest_requests(
    rows: list[dict[str, Any]],
) -> Iterator[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """Select the latest run of each comparable request in one vendor's detailed inventory."""
    groups: dict[tuple[str, str, int, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["reason"] == "nonstandard validation settings":
            continue
        key = row["technique"], row["intensity"], row["seed"], row["tier"], row["transport"]
        groups[key].append(row)
    for (_, _, _, tier, _), runs in sorted(groups.items()):
        dimensions = ("generated", "received") if tier == "ingest" else ("generated",)
        yield latest_run(runs, *dimensions), runs


def plan(
    root: Path,
    vendor: str,
    now: int,
    days: int,
    warn_days: int | None = None,
    *,
    also_from: Sequence[Path] = (),
) -> dict[str, Any]:
    """Group equivalent default requests. Do not reuse stale verdicts."""
    if warn_days is not None and warn_days < 0:
        raise ValueError("negative warning period")
    rows, invalid = inventory(
        root, load_catalog(TECHNIQUE_CATALOG), vendor, now, days, details=True, also_from=also_from
    )
    report: dict[str, Any] = dict(
        schema="replicant-refresh-1",
        as_of=now,
        vendor=vendor,
        max_days=days,
        detection="not_run",
        refresh=[],
        current=[],
        investigate=[],
        review=[],
        invalid=invalid,
    )
    deadlines: list[int] = []
    if warn_days is not None:
        report.update(schema="replicant-refresh-2", warn_days=warn_days, expiring=[])
    for row in rows:
        if row["reason"]:
            report["review"].append(dict(run=row["run"], reason=row["reason"], stale=row["stale"]))
    for latest, runs in latest_requests(rows):
        if latest["reason"]:
            # Only manual review is safe if the latest request cannot be verified.
            continue
        technique, intensity, seed = latest["technique"], latest["intensity"], latest["seed"]
        tier, transport = latest["tier"], latest["transport"]
        history = [
            {key: r[key] for key in ("run", "ended", "stale", "artifacts", "components")}
            for r in runs
            if r["stale"]
        ]
        item: dict[str, Any] = dict(
            technique=technique,
            intensity=intensity,
            seed=seed,
            tier=tier,
            transport=transport,
            history=history,
        )
        action = "refresh"
        if not latest["stale"]:
            item.update({k: latest[k] for k in ("run", "ended", "generated", "received")})
            action = "investigate" if _failed(latest) else "current"
            if warn_days is not None:
                expiry = expires_at(latest["ended"], days)
                deadlines.append(expiry)
                item["expires_at"] = expiry
                if action == "current" and expiry <= now + warn_days * DAY:
                    action = "expiring"
        if action in ("expiring", "refresh"):
            argv = [
                "replicant",
                "validate",
                technique,
                "--vendor",
                vendor,
                "--intensity",
                intensity,
                "--seed",
                str(seed),
                "--tier",
                tier,
            ]
            if tier == "ingest":
                argv.extend(["--transport", transport])
            item["argv"] = argv
        report[action].append(item)
    if warn_days is not None:
        report["expiring"].sort(key=lambda r: r["expires_at"])
        report["next_expiry"] = min(deadlines, default=None)
    if not rows and not invalid:
        report.update(verdict="inconclusive", reason="no matching local evidence")
    elif any(report.get(k) for k in ("invalid", "investigate", "review", "refresh", "expiring")):
        report["verdict"] = "action_required"
    else:
        report["verdict"] = "current"
    return report


def _write_suite(report: dict[str, Any], path: Path, limit: int) -> dict[str, Any]:
    """Export exactly the repeatable requests, preserving each local transport."""
    if (
        not 1 <= limit <= 500
        or path.exists()
        or path.is_symlink()
        or any(RUN.fullmatch(part) for part in path.resolve().parts)
    ):
        raise ValueError("invalid suite size or destination")
    if report["invalid"]:
        return dict(status="withheld", cases=0)
    pending = report["refresh"] + report.get("expiring", [])
    if not pending:
        return dict(status="empty", cases=0, remaining=0)
    cases = []
    for item in pending[:limit]:
        transport = item["transport"]
        case = Case(
            id="-".join(
                [
                    item["technique"],
                    report["vendor"],
                    item["intensity"],
                    str(item["seed"]),
                    item["tier"],
                    transport,
                ]
            ),
            technique=item["technique"],
            intensity=item["intensity"],
            seed=item["seed"],
            vendor=report["vendor"],
            tier=item["tier"],
            transport=None if item["tier"] == "plan" else transport,
        )
        cases.append(case)
    suite = Suite(version=1, cases=cases)
    content = yaml.safe_dump(
        suite.model_dump(exclude_unset=True, exclude_none=True), sort_keys=False
    )
    with path.open("x", encoding="utf-8") as stream:
        stream.write(content)
    return dict(status="written", cases=len(cases), remaining=len(pending) - len(cases))


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    evidence_inputs(cli)
    cli.add_argument("--vendor", choices=VENDORS, action="append")
    cli.add_argument("--max-days", type=int, action="append")
    cli.add_argument(
        "--warn-days",
        type=int,
        action="append",
        help="Include deadlines and flag passes expiring within this many days",
    )
    cli.add_argument(
        "--write-suite",
        type=Path,
        action="append",
        help="New YAML file for stale and expiring requests",
    )
    cli.add_argument("--limit", type=int, action="append", help="Maximum exported cases (1 to 500)")
    args = cli.parse_args()
    try:
        if any(
            opt and len(opt) > 1
            for opt in (args.vendor, args.max_days, args.warn_days, args.write_suite, args.limit)
        ) or (args.limit and not args.write_suite):
            raise ValueError("ambiguous refresh options")
        report = plan(
            args.directory,
            (args.vendor or ["fortigate"])[0],
            int(time.time()),
            (args.max_days or [30])[0],
            args.warn_days[0] if args.warn_days else None,
            also_from=args.also_from,
        )
        if args.write_suite:
            report["suite"] = _write_suite(report, args.write_suite[0], (args.limit or [500])[0])
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        report = dict(
            verdict="inconclusive",
            detection="not_run",
            reason="check inventory, age limits, repeated options and suite destination",
        )
    print(json.dumps(report, indent=2))
    return {"current": 0, "action_required": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
