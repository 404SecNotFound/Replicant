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
"""Report rule field compatibility on one synthetic plan in Markdown or JSON."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from tools import portability
from tools.field_review import Measurement
from tools.value_review import _LABELS, _VENDORS, Check

_PRIORITY = ("inconclusive", "blocked", "adapt", "direct")
_GUIDANCE = {
    "no_rows": "Check the action spelling and select a preset that exercises it.",
    "unmapped": "Obtain a native mapping or revise the field requirement.",
    "missing": "Review the first missing value and narrow the action scope if appropriate.",
    "label": "Verify the slot label and role in the target parser.",
    "ambiguous_action": "Find a distinct action filter before using this field.",
    "collapsed": "Find a key that separates the merged groups.",
    "split": "Check normalization before joining the split groups.",
}


def _advice(vendor: str, logical: str, row: dict[str, Any]) -> str:
    if row["action_faults"]:
        return "Check the action translation across the entire family."
    if row["status"] in _GUIDANCE:
        if row.get("alternative") and not row["faults"]:
            alt = row["alternative"]
            key = alt["action_key"] or alt["native"]
            return (
                f"Review {key} as an alternative. It distinguished "
                f"{alt['checked_actions']} actions across {alt['checked_action_rows']} rows."
            )
        return _GUIDANCE[row["status"]]
    if row["verdict"] == "blocked":
        return "Compare the parsed type, label and value with the plan at the first fault."
    native = row["native"]
    label = _LABELS.get((vendor, logical))
    parts = [f"Use {native} with label {label}." if label else f"Use {native}."]
    if "value" in row["changes"]:
        parts.append(
            {
                ("checkpoint", "rt"): "Normalize milliseconds to seconds.",
                ("paloalto", "proto"): "Map protocol names to IANA numbers.",
            }.get((vendor, logical), "Review the native value translation.")
        )
    if row["action_key"]:
        parts.append(f"Filter on {row['action_key']} using the native spelling.")
    if row["logical_groups"] == 1:
        parts.append("Exercise multiple groups before relying on this key.")
    return " ".join(parts)


def _verdict(rows: list[dict[str, Any]]) -> str:
    return min((str(row["verdict"]) for row in rows), key=_PRIORITY.index)


def _profile(
    orch: Orchestrator, events: list[EventRecord], selectors: dict[str, bool]
) -> dict[str, Any]:
    # Run the grouping audit unchanged. An independent pass on the same plan
    # checks native values even when a wrong translation preserves every group.
    fields = portability._measure(orch, events, selectors)["fields"]
    vendor = orch.profile.name
    presence = {}
    values = {}
    filters = {}
    families: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for key, row in fields.items():
        scope, logical = key.split("/")
        family, _, action = scope.partition("@")
        families[family].append((key, logical, action))
        presence[key] = Measurement(row["required"], row["native"])
        values[key] = Check(row["native"])
        filters[key] = Check(row["action_key"])

    for line, event in enumerate(events, 1):
        selected = families.get(f"{event.log_type}:{event.subtype}")
        if not selected:
            continue
        record = parse_cef_line(orch.render_line(event))
        if record["device_vendor"] != _VENDORS[vendor]:
            raise ValueError("unexpected vendor")
        for key, logical, action in selected:
            if action:
                filters[key].observe(orch.profile, event, "act", record, line)
                if action != event.action:
                    continue
            presence[key].observe(record, line, event.action)
            values[key].observe(orch.profile, event, logical, record, line)

    for key, row in fields.items():
        field, value, action_check = presence[key], values[key], filters[key]
        lines = (
            row["first_fault_line"],
            field.first_missing_line,
            value.first_fault_line,
            action_check.first_fault_line,
        )
        row.update(
            present=field.present,
            missing_by_action=field.missing_by_action,
            matched=value.matched,
            faults=value.faults,
            action_rows=action_check.planned,
            action_faults=action_check.faults,
            first_fault_line=min((line for line in lines if line is not None), default=None),
        )
        if row["status"] == "no_rows":
            row["verdict"] = "inconclusive"
        elif (
            row["status"] not in {"direct", "adapt"}
            or field.present != row["rows"]
            or value.matched != row["rows"]
            or action_check.matched != action_check.planned
        ):
            row["verdict"] = "blocked"
        else:
            row["verdict"] = row["status"]
        row["next_step"] = _advice(vendor, key.split("/")[1], row)

    return dict(fields=fields, verdict=_verdict([r for r in fields.values() if r["required"]]))


def review(args: argparse.Namespace) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    technique = catalog.by_id(args.technique)
    selectors = portability.select_fields(technique, args)
    request = RunRequest(
        technique_id=technique.id,
        controls="both",
        no_send=True,
        seed=args.seed,
        intensity=args.intensity,
    )
    plan = Orchestrator(catalog, Settings()).build_plan(request)
    if (
        plan.truncated
        or not plan.events
        or {(e.log_type, e.subtype) for e in plan.events} != set(technique.logical_families())
    ):
        raise ValueError("incomplete plan")
    profiles = {
        vendor: _profile(Orchestrator(catalog, Settings(vendor=vendor)), plan.events, selectors)
        for vendor in (args.vendor or VENDORS)
    }
    return dict(
        schema="replicant-rule-report-1",
        technique=technique.id,
        seed=args.seed,
        intensity=args.intensity,
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        transferability=technique.transferability,
        limitation=technique.transferability_note,
        scope="Synthetic CEF fields, grouping and filters only",
        profiles=profiles,
        verdict=_verdict(list(profiles.values())),
    )


def markdown(data: dict[str, Any]) -> str:
    lines = [
        f"# Rule compatibility · {data['verdict']}",
        "",
        "Synthetic CEF only. Delivery and detection remain `not_run`.",
        "",
    ]
    if "profiles" not in data:
        return "\n".join(lines + [data["reason"]])
    lines.extend(
        [
            f"**{data['technique']}** · {data['intensity']} · seed {data['seed']} · "
            f"{data['events']} records · {data['transferability']}",
            "",
            *([data["limitation"], ""] if data["limitation"] else []),
            f"Plan SHA-256 `{data['plan_sha256']}`",
        ]
    )
    for vendor, profile in data["profiles"].items():
        lines.extend(
            [
                "",
                f"## {vendor} · {profile['verdict']}",
                "",
                "| Field | Role | Native | Present | Matched | Groups (plan / CEF) "
                "| Result | Next step |",
                "| --- | --- | --- | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for key, row in profile["fields"].items():
            role = "required" if row["required"] else "optional"
            n = row["rows"]
            detail = [] if row["status"] in ("direct", "adapt") else [row["status"]]
            detail.extend(row["faults"])
            detail.extend("filter " + s for s in row["action_faults"])
            if row["first_fault_line"]:
                detail.append(f"line {row['first_fault_line']}")
            reason = " (" + ", ".join(dict.fromkeys(detail)) + ")" if detail else ""
            lines.append(
                f"| `{key}` | {role} | {row['native'] or 'unmapped'} | {row['present']}/{n} "
                f"| {row['matched']}/{n} | {row['logical_groups']} / {row['native_groups']} "
                f"| **{row['verdict']}**{reason} | {row['next_step']} |"
            )
    return "\n".join(lines)


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique")
    cli.add_argument("--group-by", action="append", required=True, metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--optional", action="append", default=[], metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args()
    try:
        data = review(args)
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(verdict="inconclusive", reason="Check selectors, preset and rendered CEF.")
    data.update(delivery="not_run", detection="not_run")
    print(json.dumps(data, indent=2) if args.json else markdown(data))
    return {"direct": 0, "adapt": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
