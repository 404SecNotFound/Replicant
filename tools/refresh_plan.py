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
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import DAY, expires_at, inventory, latest_run


def _failed(row: dict[str, Any]) -> bool:
    return bool(
        row["generated"] != "pass" or (row["tier"] == "ingest" and row["received"] != "pass")
    )


def plan(
    root: Path, vendor: str, now: int, days: int, warn_days: int | None = None
) -> dict[str, Any]:
    """Group equivalent default requests. Do not reuse stale verdicts."""
    if warn_days is not None and warn_days < 0:
        raise ValueError("negative warning period")
    rows, invalid = inventory(
        root, load_catalog(TECHNIQUE_CATALOG), vendor, now, days, details=True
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
    groups: dict[tuple[str, str, int, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["reason"]:
            report["review"].append(dict(run=row["run"], reason=row["reason"], stale=row["stale"]))
            if row["reason"] == "nonstandard validation settings":
                continue
        key = row["technique"], row["intensity"], row["seed"], row["tier"], row["transport"]
        groups[key].append(row)
    for (technique, intensity, seed, tier, transport), runs in sorted(groups.items()):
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
        dimensions = ("generated", "received") if tier == "ingest" else ("generated",)
        latest = latest_run(runs, *dimensions)
        if latest["reason"]:
            # Only manual review is safe if the latest request cannot be verified.
            continue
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


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--vendor", choices=VENDORS, default="fortigate")
    cli.add_argument("--max-days", type=int, default=30)
    cli.add_argument(
        "--warn-days",
        type=int,
        help="Include deadlines and flag passes expiring within this many days",
    )
    args = cli.parse_args()
    try:
        report = plan(args.directory, args.vendor, int(time.time()), args.max_days, args.warn_days)
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        report = dict(
            verdict="inconclusive", detection="not_run", reason="check the inventory and age limits"
        )
    print(json.dumps(report, indent=2))
    return {"current": 0, "action_required": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
