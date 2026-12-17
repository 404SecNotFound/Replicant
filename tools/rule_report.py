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
"""Report rule field compatibility on synthetic plans in Markdown or JSON."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass, field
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


@dataclass
class _AcrossPlans:
    group: portability.Group
    first_fault: dict[str, int] | None = None


@dataclass
class _ControlGroups:
    """Group by the native tuple before inspecting the source control label."""

    family: str
    action: str
    native: tuple[str, ...]
    positive: dict[tuple[str, ...], int] = field(default_factory=dict)
    benign: dict[tuple[str, ...], int] = field(default_factory=dict)
    first_shared: dict[str, int] | None = None

    def observe(self, line: int, event: EventRecord, record: dict[str, str]) -> None:
        if self.family != f"{event.log_type}:{event.subtype}" or (
            self.action and event.action != self.action
        ):
            return
        key = tuple(record.get(name, "") for name in self.native)
        groups = self.positive if event.control == "positive" else self.benign
        groups.setdefault(key, line)
        if self.first_shared is None and key in self.positive and key in self.benign:
            self.first_shared = dict(positive=self.positive[key], benign=self.benign[key])

    def result(self, fields_verdict: str) -> dict[str, Any]:
        if fields_verdict in ("blocked", "inconclusive"):
            return dict(verdict=fields_verdict, reason="check_required_fields")
        shared = len(self.positive.keys() & self.benign.keys())
        counts = dict(
            positive_groups=len(self.positive),
            benign_groups=len(self.benign),
            shared_groups=shared,
            first_shared_lines=self.first_shared,
        )
        if not self.positive or not self.benign:
            return dict(counts, verdict="inconclusive", reason="missing_control")
        if shared:
            return dict(counts, verdict="blocked", reason="shared_groups")
        return dict(counts, verdict=fields_verdict, reason="separate")


def _profile(
    orch: Orchestrator,
    events: list[EventRecord],
    selectors: dict[str, bool],
    *,
    pool: dict[str, _AcrossPlans] | None = None,
    separate_controls: bool = False,
    seed: int,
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
        if pool is not None and key not in pool:
            pool[key] = _AcrossPlans(
                portability.Group(
                    row["required"], logical, row["native"], action, row["action_key"]
                )
            )

    groups = None
    if separate_controls:
        required = [key for key, needed in selectors.items() if needed]
        scopes = {key.split("/")[0] for key in required}
        if len(scopes) != 1:
            raise ValueError("grouping requires one common family and action")
        family, _, action = scopes.pop().partition("@")
        groups = _ControlGroups(
            family, action, tuple(fields[key]["native"] or "" for key in required)
        )

    for line, event in enumerate(events, 1):
        selected = families.get(f"{event.log_type}:{event.subtype}")
        if not selected:
            continue
        record = parse_cef_line(orch.render_line(event))
        if record["device_vendor"] != _VENDORS[vendor]:
            raise ValueError("unexpected vendor")
        if groups is not None:
            groups.observe(line, event, record)
        for key, logical, action in selected:
            # Track equality across the entire set, including out-of-scope
            # actions that could collide with a filter on another seed.
            if pool is not None:
                pool[key].group.observe(line, event, record)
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
        if pool is not None and pool[key].first_fault is None:
            faults = [row["first_fault_line"], pool[key].group.first_fault_line]
            first = min((n for n in faults if n is not None), default=None)
            if first is not None:
                pool[key].first_fault = dict(seed=seed, line=first)

    verdict = _verdict([r for r in fields.values() if r["required"]])
    if groups is None:
        return dict(fields=fields, verdict=verdict)
    controls = groups.result(verdict)
    return dict(fields=fields, control_groups=controls, verdict=controls["verdict"])


def review(
    args: argparse.Namespace, pools: dict[str, dict[str, _AcrossPlans]] | None = None
) -> dict[str, Any]:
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
        vendor: _profile(
            Orchestrator(catalog, Settings(vendor=vendor)),
            plan.events,
            selectors,
            seed=args.seed,
            separate_controls=args.require_separate_controls,
            pool=pools[vendor] if pools is not None else None,
        )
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


def _combined_field(
    item: _AcrossPlans, samples: list[dict[str, Any]], vendor: str, key: str, minimum: int
) -> dict[str, Any]:
    by_seed = {s["seed"]: s["profiles"][vendor]["fields"][key] for s in samples}
    result = item.group.result()
    # A line number is meaningful only in its own source plan.
    del result["first_fault_line"]
    untested = [n for n, r in by_seed.items() if not r["rows"]]
    result.update(
        first_fault=item.first_fault,
        untested_seeds=untested,
        single_group_seeds=[n for n, r in by_seed.items() if r["logical_groups"] == 1],
        matched=sum(r["matched"] for r in by_seed.values()),
        present=sum(r["present"] for r in by_seed.values()),
    )
    verdict = _verdict(list(by_seed.values()))
    if untested:
        verdict, advice = "inconclusive", "Exercise the missing action in each selected plan."
    elif result["status"] in _GUIDANCE:
        verdict, advice = "blocked", _GUIDANCE[result["status"]]
    elif verdict == "blocked":
        advice = next(r["next_step"] for r in by_seed.values() if r["verdict"] == "blocked")
    elif result["logical_groups"] < minimum:
        verdict, advice = (
            "inconclusive",
            f"Exercise at least {minimum} distinct groups across the selected plans.",
        )
    else:
        verdict = result["status"]
        advice = _advice(vendor, key.split("/")[1], dict(result, verdict=verdict, action_faults={}))
    return dict(result, verdict=verdict, next_step=advice)


def review_samples(args: argparse.Namespace) -> dict[str, Any]:
    seeds = args.seed or [1337]
    minimum = 1 if args.min_groups is None else args.min_groups
    if (
        len(set(seeds)) != len(seeds)
        or min(seeds) < 0
        or minimum < 1
        or (args.vendor and len(set(args.vendor)) != len(args.vendor))
    ):
        raise ValueError("invalid sample request")

    def request(seed: int) -> argparse.Namespace:
        return argparse.Namespace(**(vars(args) | {"seed": seed}))

    if len(seeds) == 1 and args.min_groups is None:
        return review(request(seeds[0]))
    # Release the events of each plan before building the next one. Retain
    # only the grouping maps and the per-plan reports.
    pools: dict[str, dict[str, _AcrossPlans]] = defaultdict(dict)
    samples = [review(request(seed), pools) for seed in seeds]
    profiles = {}
    for vendor, pool in pools.items():
        fields = {
            key: _combined_field(item, samples, vendor, key, minimum) for key, item in pool.items()
        }
        checks = [r for r in fields.values() if r["required"]]
        profile: dict[str, Any] = dict(fields=fields)
        if args.require_separate_controls:
            # Never join independent synthetic runs, even if addresses recur.
            controls = [
                dict(s["profiles"][vendor]["control_groups"], seed=s["seed"]) for s in samples
            ]
            profile["control_groups_by_seed"] = controls
            checks.extend(controls)
        profiles[vendor] = dict(profile, verdict=_verdict(checks))
    first = samples[0]
    return dict(
        schema="replicant-rule-samples-1",
        technique=first["technique"],
        intensity=first["intensity"],
        min_groups=minimum,
        events=sum(s["events"] for s in samples),
        samples=samples,
        transferability=first["transferability"],
        limitation=first["limitation"],
        scope=first["scope"],
        profiles=profiles,
        verdict=_verdict(list(profiles.values())),
    )


def _control_markdown(seed: int, controls: dict[str, Any]) -> str:
    prefix = f"Control groups · seed {seed} · **{controls['verdict']}**"
    if controls["reason"] == "check_required_fields":
        return prefix + " · withheld pending required field checks"
    details = (
        f" · {controls['positive_groups']} positive · {controls['benign_groups']} benign"
        f" · {controls['shared_groups']} shared"
    )
    if controls["reason"] == "missing_control":
        details += " · missing control"
    pair = controls["first_shared_lines"]
    if pair:
        details += f" · positive line {pair['positive']}, benign line {pair['benign']}"
    return prefix + details


def _sample_markdown(data: dict[str, Any]) -> list[str]:
    lines = [
        f"**{data['technique']}** · {data['intensity']} · {data['events']} records · "
        f"{data['transferability']} · minimum groups {data['min_groups']}",
        *([data["limitation"]] if data["limitation"] else []),
        "",
    ]
    for sample in data["samples"]:
        lines.append(
            f"- Seed {sample['seed']} · {sample['events']} rows · {sample['verdict']} · "
            f"plan SHA-256 `{sample['plan_sha256']}`"
        )
    for vendor, profile in data["profiles"].items():
        lines.extend(
            [
                "",
                f"## {vendor} · {profile['verdict']}",
                "",
                "| Field | Role | Native | Matched | Groups (plan / CEF) "
                "| Untested seeds | Result | Next step |",
                "| --- | --- | --- | ---: | ---: | --- | --- | --- |",
            ]
        )
        for key, row in profile["fields"].items():
            role = "required" if row["required"] else "optional"
            absent = ", ".join(map(str, row["untested_seeds"])) or "none"
            fault = row["first_fault"]
            location = f" · seed {fault['seed']}, line {fault['line']}" if fault else ""
            issue = f" ({row['status']})" if row["status"] in _GUIDANCE else ""
            lines.append(
                f"| `{key}` | {role} | {row['native'] or 'unmapped'} "
                f"| {row['matched']}/{row['rows']} "
                f"| {row['logical_groups']} / {row['native_groups']} | {absent} "
                f"| **{row['verdict']}**{issue}{location} | {row['next_step']} |"
            )
        for controls in profile.get("control_groups_by_seed", []):
            lines.extend(["", _control_markdown(controls["seed"], controls)])
    return lines


def markdown(data: dict[str, Any]) -> str:
    lines = [
        f"# Rule compatibility · {data['verdict']}",
        "",
        "Synthetic CEF only. Delivery and detection remain `not_run`.",
        "",
    ]
    if "samples" in data:
        return "\n".join(lines + _sample_markdown(data))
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
        if "control_groups" in profile:
            lines.extend(["", _control_markdown(data["seed"], profile["control_groups"])])
    return "\n".join(lines)


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique")
    cli.add_argument("--group-by", action="append", required=True, metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--optional", action="append", default=[], metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--vendor", action="append", choices=VENDORS)
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument(
        "--seed",
        type=int,
        action="append",
        help="Repeat to check several plans together (default 1337)",
    )
    cli.add_argument(
        "--min-groups",
        type=int,
        help="Require this many distinct groups per required key across all plans",
    )
    cli.add_argument(
        "--require-separate-controls",
        action="store_true",
        help="Require disjoint positive and benign groups on the combined required key per seed",
    )
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args()
    try:
        data = review_samples(args)
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(
            verdict="inconclusive",
            reason="Check selector scopes, unique seeds, group minimum, preset and CEF.",
        )
    data.update(delivery="not_run", detection="not_run")
    print(json.dumps(data, indent=2) if args.json else markdown(data))
    return {"direct": 0, "adapt": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
