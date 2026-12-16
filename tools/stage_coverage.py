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
"""Build an offline dashboard of planned scenario controls and field mapping gaps."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.profiles.base import VendorProfile
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.advisory import build_advisory
from replicant.scenario.composer import ComposedPlan, compose
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from replicant.validation.evaluator import _value
from tools.mapping_gaps import _GUIDANCE

NAMES = {"fortigate": "FortiGate", "paloalto": "PAN-OS", "checkpoint": "Check Point"}
FILTERS = {
    "all": "All stages",
    "issues": "Incomplete",
    "unpaired": "No foil",
    "parser": "Parser only",
    **{key: f"{name} gaps" for key, name in NAMES.items()},
}


def _gaps(
    plan: ComposedPlan, catalog: Catalog, profiles: dict[str, VendorProfile]
) -> list[dict[str, Counter[str]]]:
    """Count only populated fields in their own family, including benign records."""
    missing = {}
    for stage in plan.stages:
        technique = catalog.by_id(stage.technique_id)
        keys = sorted(set(technique.cef_fields_held + technique.cef_fields_varied))
        for family, subtype in technique.logical_families():
            missing[stage.index, family, subtype] = [
                (vendor, field)
                for vendor, profile in profiles.items()
                for field in profile.detection_fields(
                    keys, log_type=family, subtype=subtype
                ).unavailable
            ]
    if plan.stage_indices is None:
        raise ValueError("missing stage membership")
    counts = [{v: Counter[str]() for v in profiles} for _ in plan.stages]
    observed: Counter[tuple[int, str]] = Counter()
    for i, event in zip(plan.stage_indices, plan.events, strict=True):
        observed[i, event.control] += 1
        for vendor, key in missing[i, event.log_type, event.subtype]:
            if _value(event, key) is not None:
                counts[i][vendor][f"{event.log_type}:{event.subtype}/{key}"] += 1
    for stage in plan.stages:
        if (
            observed[stage.index, "positive"] != stage.event_count
            or observed[stage.index, "negative"] != stage.negative_count
        ):
            raise ValueError("inconsistent stage counts")
    return counts


def review(seed: int) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    scenarios = load_scenario_catalog(SCENARIO_CATALOG, catalog)
    planner = Orchestrator(catalog, Settings())
    profiles = {v: Orchestrator(catalog, Settings(vendor=v)).profile for v in VENDORS}
    chains = {}
    for scenario in scenarios.scenarios:
        plan = compose(
            scenario,
            catalog.by_id,
            planner.engine,
            seed,
            DEFAULT_ANCHOR_EPOCH,
            planner.entities,
            controls="both",
            track_stages=True,
        )
        _, coverage = build_advisory(scenario, plan, catalog)
        stages = []
        for row, gaps in zip(
            coverage["stage_controls"], _gaps(plan, catalog, profiles), strict=True
        ):
            t = catalog.by_id(row["technique_id"])
            joins = [
                k.removesuffix("_stage_indices")
                for k, indices in coverage.items()
                if k.endswith("_stage_indices")
                and k != "truncated_stage_indices"
                and row["index"] in indices
            ]
            stages.append(
                dict(
                    **row,
                    name=t.name,
                    parser_only=t.transferability == "parser-only",
                    limitation=t.transferability_note,
                    joins=joins,
                    gaps=gaps,
                    tactics=t.attack.tactics if row["positive"] else [],
                )
            )
        chains[scenario.id] = dict(
            name=scenario.name,
            plan_sha256=plan_digest(plan.events),
            stages=stages,
            control_verdict=coverage["control_verdict"],
        )
        del plan
    if not chains:
        raise ValueError("empty catalog")
    return dict(
        schema="replicant-stage-coverage-1",
        seed=seed,
        anchor_epoch=DEFAULT_ANCHOR_EPOCH,
        as_of=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        controls="both",
        scenarios=chains,
        delivery="not_run",
        detection="not_run",
    )


def _tags(row: dict[str, Any]) -> list[str]:
    tags = ["all"]
    if row["issues"]:
        tags.append("issues")
    if not row["declares_negative"]:
        tags.append("unpaired")
    if row["parser_only"]:
        tags.append("parser")
    return tags + [v for v in VENDORS if row["gaps"][v]]


def _stage(row: dict[str, Any]) -> str:
    tags = _tags(row)
    alerts = [i.replace("_", " ").capitalize() for i in row["issues"]]
    help_text = []
    if alerts:
        help_text.append("Check the stage preset and generation limits before a paired test.")
    if "unpaired" in tags:
        alerts.append("No foil")
        help_text.append("Arrange a separate benign comparison for this stage.")
    if "parser" in tags:
        alerts.append("Parser only")
    if row["limitation"]:
        if not row["parser_only"]:
            alerts.append("Review limits")
        help_text.append(row["limitation"])
    for vendor, fields in row["gaps"].items():
        if fields:
            alerts.append(NAMES[vendor])
        for field, count in fields.items():
            advice = _GUIDANCE.get(field.split("/")[-1], "Check the native parser mapping.")
            help_text.append(f"{NAMES[vendor]} · {field} · {count:,} planned values. {advice}")
    badges = "".join(f"<b>{escape(a)}</b>" for a in alerts) or "<span>No gaps flagged</span>"
    for label, items in [("Positive tactics", row["tactics"]), ("Plan correlations", row["joins"])]:
        text = ", ".join(item.replace("_", " ") for item in items) or "None"
        help_text.append(f"{label} · {text}")
    notes = "".join(f"<li>{escape(note)}</li>" for note in help_text)
    return f"""<details class="{' '.join(tags)}"><summary>
<span class="ref">{row['index']:02} &nbsp; {escape(row['technique_id'])}</span>
<span class="name">{escape(row['name'])}<small>{escape(row['intensity'])} preset</small></span>
<span class="number">{row['positive']:,}<small>Positive</small></span>
<span class="number">{row['negative']:,}<small>Benign</small></span>
<span class="alerts">{badges}</span></summary><ul>{notes}</ul></details>"""


def page(data: dict[str, Any]) -> str:
    chains = data["scenarios"]
    rows = [r for chain in chains.values() for r in chain["stages"]]
    counts = Counter(key for r in rows for key in _tags(r))
    filters = "".join(
        f'<input type="radio" name="view" id="{key}"'
        + (" checked" if key == "all" else "")
        + (" disabled" if not counts[key] else "")
        + f'><label for="{key}">{label} <strong>{counts[key]}</strong></label>'
        for key, label in FILTERS.items()
    )
    sections = []
    for sid, chain in chains.items():
        stages = "".join(_stage(row) for row in chain["stages"])
        command = (
            f"replicant scenario show {sid} --controls both --seed {data['seed']} "
            f"--anchor {data['anchor_epoch']} --json"
        )
        sections.append(f"""<section><h2><span>{escape(sid)}</span>{escape(chain["name"])}</h2>
            {stages}<code>{escape(command)}</code></section>""")
    style = Path(__file__).with_suffix(".css").read_text(encoding="utf-8")
    positive = sum(r["positive"] for r in rows)
    negative = sum(r["negative"] for r in rows)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scenario coverage · Replicant</title><style>{style}</style></head>
<body><main><header><div><strong>REPLICANT &nbsp; / &nbsp; SYNTHETIC PLANS</strong>
<h1>Scenario coverage</h1>
<p>{len(chains)} scenarios &nbsp; · &nbsp; Seed {data['seed']} &nbsp; · &nbsp; {data['as_of']}</p>
</div><dl><div><dt>Positive</dt><dd>{positive:,}</dd></div>
<div><dt>Benign</dt><dd>{negative:,}</dd></div></dl></header>
<p>Expand a stage for its tactics, correlations and next checks. Profile gaps count planned
fields without native mappings. Delivery, parsing and alerts remain untested.</p>
<div class="views" role="group" aria-label="Filter stages">{filters}
<div class="chains">{''.join(sections)}</div></div>
<footer>Totals cover the full plan. Filters can overlap. Stage numbers start at zero.
Regenerate after catalog, generator or profile changes.</footer></main></body></html>
"""


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path, required=True, help="new report directory")
    cli.add_argument("--seed", type=int, default=1337)
    args = cli.parse_args()
    try:
        if args.out.exists() or args.seed < 0:
            raise ValueError("invalid output or seed")
        data = review(args.seed)
        html = page(data)
        args.out.mkdir(mode=0o700, parents=True)
        for name, content in [
            ("index.html", html),
            ("stages.json", json.dumps(data, indent=2) + "\n"),
        ]:
            with (args.out / name).open("x", encoding="utf-8") as out:
                out.write(content)
    except (ValueError, KeyError, OSError, OverflowError, NotImplementedError):
        print("Check the seed, catalog and a new output directory.", file=sys.stderr)
        return 2
    return int(any(c["control_verdict"] != "complete" for c in data["scenarios"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
