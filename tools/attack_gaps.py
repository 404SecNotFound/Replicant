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
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunManifest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.replay import read_recipe
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import snapshot
from tools.evidence_json import load_evidence

ACTIONS = {
    "failed": "inspect failed measurement",
    "stale": "review drift and repeat stale measurement",
    "missing_plan": "validate plan",
    "missing_receipt": "validate local receipt",
    "current": "review field and transferability limits",
}


def _measurement(runs: list[dict[str, Any]], key: str) -> dict[str, Any]:
    if not runs:
        return dict(status="not_run")
    current = [r for r in runs if not r["stale"]]
    if not current:
        return dict(status="stale", run=runs[0]["run"], reasons=runs[0]["stale"])
    # Within one second the recorded order is unknown. Keep the failure visible.
    row = max(current, key=lambda r: (r["ended"], r[key] != "pass", r["run"]))
    return dict(status=row[key], run=row["run"], ended=row["ended"])


def _priority(plan: str, receipt: str) -> str:
    if any(s.startswith("fail") for s in (plan, receipt)):
        return "failed"
    if "stale" in (plan, receipt):
        return "stale"
    if plan != "pass":
        return "missing_plan"
    return "current" if receipt == "pass" else "missing_receipt"


def _matches(pack: Path, settings: Settings, args: argparse.Namespace) -> bool:
    recipe = read_recipe(pack / "replay.json")
    manifest = RunManifest.model_validate(load_evidence((pack / "manifest.json").read_bytes()))
    return (
        recipe.intensity == args.intensity
        and recipe.seed == args.seed
        and recipe.controls == "both"
        and recipe.duration is None
        and not recipe.param_overrides
        and recipe.anchor_epoch == settings.anchor_epoch
        and manifest.transport in ("none", args.transport)
    )


def report(args: argparse.Namespace, now: int) -> dict[str, Any]:
    focus = set(args.focus)
    if args.seed < 0 or any(
        not re.fullmatch(r"T(?:A[0-9]{4}|[0-9]{4}(?:\.[0-9]{3})?)", key) for key in focus
    ):
        raise ValueError("invalid preset or ATT&CK identifier")
    data = snapshot(args.directory, args.vendor, now, args.max_days)
    catalog = load_catalog(TECHNIQUE_CATALOG)
    settings = Settings(vendor=args.vendor)
    profile = Orchestrator(catalog, settings).profile
    ids = {t.id for t in catalog.techniques}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    outside = []
    for row in data["runs"]:
        if row["technique"] not in ids or not _matches(args.directory / row["run"], settings, args):
            outside.append(row["run"])
            continue
        grouped[row["technique"]].append(row)

    entries: list[dict[str, Any]] = []
    tactics: dict[str, Counter[str]] = defaultdict(Counter)
    techniques: dict[str, list[str]] = defaultdict(list)
    for t in catalog.techniques:
        runs = grouped[t.id]
        plan = _measurement(runs, "generated")
        receipt = _measurement([r for r in runs if r["tier"] == "ingest"], "received")
        priority = _priority(plan["status"], receipt["status"])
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
            )
        )
    order = list(ACTIONS)
    entries.sort(key=lambda r: (order.index(r["priority"]), not r["focus"], r["technique"]))
    return dict(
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


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--vendor", choices=VENDORS, default="fortigate")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--max-days", type=int, default=30)
    cli.add_argument("--transport", choices=("tcp", "udp"), default="tcp")
    cli.add_argument(
        "--focus", action="append", default=[], help="prioritize a tactic or technique ID"
    )
    args = cli.parse_args()
    try:
        data = report(args, int(time.time()))
    except (ValueError, KeyError, OSError, TypeError, OverflowError):
        print(
            json.dumps(
                dict(
                    verdict="inconclusive",
                    detection="not_run",
                    reason="check evidence directory, age, seed and ATT&CK IDs",
                )
            )
        )
        return 2
    print(json.dumps(data, indent=2))
    return 1 if data["invalid"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
