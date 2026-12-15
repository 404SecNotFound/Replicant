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
"""Measure required and optional fields on a shared synthetic plan across CEF profiles."""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import ScenarioPlan
from replicant.validation.sources.file import parse_cef_line


@dataclass
class Measurement:
    required: bool
    native: str | None
    rows: int = 0
    present: int = 0
    first_missing_line: int | None = None
    missing_by_action: dict[str, int] = field(default_factory=dict)

    def observe(self, fields: dict[str, str], line: int, action: str) -> None:
        self.rows += 1
        if self.native is None:
            return
        if fields.get(self.native, "").strip():
            self.present += 1
            return
        self.missing_by_action[action] = self.missing_by_action.get(action, 0) + 1
        if self.first_missing_line is None:
            self.first_missing_line = line

    def status(self) -> str:
        if not self.rows:
            return "no_rows"
        if self.native is None:
            return "unmapped"
        return "complete" if self.rows == self.present else "missing"


def _measure(orch: Orchestrator, plan: ScenarioPlan, selectors: dict[str, bool]) -> dict[str, Any]:
    by_family: dict[str, list[tuple[str, Measurement]]] = defaultdict(list)
    metrics = {}
    for selector, required in selectors.items():
        scope, logical = selector.split("/")
        family, _, action = scope.partition("@")
        log_type, subtype = family.split(":")
        native = orch.profile.detection_field_name(logical, log_type=log_type, subtype=subtype)
        measurement = Measurement(required, native)
        metrics[selector] = measurement
        by_family[family].append((action, measurement))

    for line, event in enumerate(plan.events, 1):
        selected = by_family.get(f"{event.log_type}:{event.subtype}")
        if selected:
            fields = parse_cef_line(orch.render_line(event))
            for action, measurement in selected:
                if not action or event.action == action:
                    measurement.observe(fields, line, event.action)

    required_states = {m.status() for m in metrics.values() if m.required}
    verdict = "pass"
    if "no_rows" in required_states:
        verdict = "inconclusive"
    elif required_states != {"complete"}:
        verdict = "blocked"
    return dict(
        verdict=verdict,
        fields={k: dict(asdict(m), status=m.status()) for k, m in metrics.items()},
    )


def review(args: argparse.Namespace) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    technique = catalog.by_id(args.technique)
    families = {f"{kind}:{subtype}" for kind, subtype in technique.logical_families()}
    selectors = {}
    for key in args.require + args.optional:
        scope, _, logical = key.partition("/")
        family, sep, action = scope.partition("@")
        if sep and not re.fullmatch(r"[A-Za-z0-9_-]+", action):
            raise ValueError("invalid action")
        if family not in families or not logical or "/" in logical or key in selectors:
            raise ValueError("invalid or repeated family/field")
        selectors[key] = key in args.require
    request = RunRequest(
        technique_id=technique.id,
        seed=args.seed,
        intensity=args.intensity,
        controls="both",
        no_send=True,
    )
    plan = Orchestrator(catalog, Settings()).build_plan(request)
    if plan.truncated or not plan.events:
        raise ValueError("incomplete preset")
    actions: dict[str, dict[str, int]] = {}
    for event in plan.events:
        counts = actions.setdefault(f"{event.log_type}:{event.subtype}", {})
        counts[event.action] = counts.get(event.action, 0) + 1
    profiles = {
        vendor: _measure(Orchestrator(catalog, Settings(vendor=vendor)), plan, selectors)
        for vendor in VENDORS
    }
    states = {profile["verdict"] for profile in profiles.values()}
    return dict(
        schema="replicant-field-review-1",
        scope="Synthetic CEF field presence only",
        technique=technique.id,
        intensity=args.intensity,
        seed=args.seed,
        events=len(plan.events),
        transferability=technique.transferability,
        limitation=technique.transferability_note,
        plan_sha256=plan_digest(plan.events),
        actions_by_family=actions,
        profiles=profiles,
        verdict=next(v for v in ("inconclusive", "blocked", "pass") if v in states),
    )


def main() -> int:
    cli = argparse.ArgumentParser(
        description=__doc__,
        epilog="Exact logical action example (case-sensitive) event:system@Edit/FTNTFGTcfgpath.",
    )
    cli.add_argument("technique")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--require", action="append", required=True, metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--optional", action="append", default=[], metavar="FAMILY[@ACTION]/FIELD")
    args = cli.parse_args()
    try:
        data = review(args)
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(
            verdict="inconclusive",
            reason="Check the preset, family/field selectors and CEF rendering.",
        )
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
