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
"""Check whether equality groups and optional action filters survive local CEF rendering."""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, RunRequest, Technique, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.evaluator import _value
from replicant.validation.sources.file import parse_cef_line


@dataclass
class Group:
    """Track both directions so a split cannot cancel a collapse in the totals."""

    required: bool
    logical: str
    native: str | None
    action: str
    action_key: str | None
    rows: int = 0
    fault: str | None = None
    first_fault_line: int | None = None
    forward: dict[str, str] = field(default_factory=dict)
    reverse: dict[str, str] = field(default_factory=dict)
    actions: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    label: str | None = None

    def fail(self, reason: str, line: int) -> None:
        if self.fault is None:
            self.fault = reason
            self.first_fault_line = line

    def observe(self, line: int, event: EventRecord, record: dict[str, str]) -> None:
        if self.action:
            # Include out-of-scope rows or the filter can appear unique by construction.
            self.actions[event.action].add(record.get(self.action_key or "", ""))
            if self.action != event.action:
                return
        self.rows += 1
        if self.native is None:
            return
        actual = record.get(self.native, "")
        expected = _value(event, self.logical)
        if not actual.strip() or expected is None or not str(expected).strip():
            self.fail("missing", line)
            return
        if re.fullmatch(r"c[ns][0-9]+", self.native):
            label = record.get(self.native + "Label", "")
            if self.label is None:
                self.label = label
            if (
                not label.strip()
                or self.label != label
                or (self.logical == "externalId" and label != "SessionID")
            ):
                self.fail("label", line)
                return
        key = str(expected)
        if self.forward.setdefault(key, actual) != actual:
            self.fail("split", line)
        if self.reverse.setdefault(actual, key) != key:
            self.fail("collapsed", line)

    def result(self) -> dict[str, Any]:
        changes = []
        if self.native and self.native != self.logical:
            changes.append("key")
        if self.label:
            changes.append("label")
        if any(k != v for k, v in self.forward.items()):
            changes.append("value")
        ambiguous = False
        if self.action:
            own = self.actions[self.action]
            others = {v for k, values in self.actions.items() if k != self.action for v in values}
            ambiguous = (
                len(own) != 1 or not all(v.strip() for v in own | others) or bool(own & others)
            )
            if self.action_key != "act" or own != {self.action}:
                changes.append("action")
        if not self.rows:
            status = "no_rows"
        elif self.native is None:
            status = "unmapped"
        elif self.fault:
            status = self.fault
        elif ambiguous:
            status = "ambiguous_action"
        else:
            status = "adapt" if changes else "direct"
        return dict(
            required=self.required,
            native=self.native,
            action_key=self.action_key,
            rows=self.rows,
            logical_groups=len(self.forward),
            native_groups=len(self.reverse),
            status=status,
            first_fault_line=self.first_fault_line,
            changes=changes,
        )


# Reviewed synthetic management operations only. The outcome in act is a
# separate signal. Never infer a replacement from coincident group counts.
_OPERATIONS = {
    "login": "Log In",
    "Edit": "Edit Object",
    "Add": "Add Object",
    "Delete": "Delete Object",
}


def _measure(
    orch: Orchestrator,
    events: list[EventRecord],
    selectors: dict[str, bool],
    use_action_alternatives: bool = False,
) -> dict[str, Any]:
    groups = {}
    alternatives: dict[str, Group] = {}
    operations = Group(False, "act", "operation", "", None)
    families: dict[str, list[Group]] = defaultdict(list)
    for key, required in selectors.items():
        scope, logical = key.split("/")
        family, _, action = scope.partition("@")
        kind, subtype = family.split(":")
        native = orch.profile.detection_field_name(logical, log_type=kind, subtype=subtype)
        action_key = (
            orch.profile.detection_field_name("act", log_type=kind, subtype=subtype)
            if action
            else None
        )
        group = Group(required, logical, native, action, action_key)
        groups[key] = group
        families[family].append(group)
        if (
            orch.profile.name == "checkpoint"
            and family == "event:system"
            and (logical == "act" or action)
        ):
            alternatives[key] = Group(
                required,
                logical,
                "operation" if logical == "act" else native,
                action,
                "operation" if action else None,
            )
            families[family].append(alternatives[key])
    for line, event in enumerate(events, 1):
        selected = families.get(f"{event.log_type}:{event.subtype}")
        if selected:
            record = parse_cef_line(orch.render_line(event))
            if alternatives and (event.log_type, event.subtype) == ("event", "system"):
                operations.observe(line, event, record)
                if (
                    record["device_vendor"] != "Check Point"
                    or record.get("act") != "Accept"
                    or (event.action == "login" and event.extra.get("status") != "success")
                    or event.action not in _OPERATIONS
                    or record.get("operation") != _OPERATIONS[event.action]
                ):
                    operations.fail("unexpected_operation", line)
            for group in selected:
                group.observe(line, event, record)
    fields = {k: g.result() for k, g in groups.items()}
    if not operations.fault and len(operations.forward) > 1:
        for key, candidate in alternatives.items():
            primary = fields[key]
            alternate = candidate.result()
            if (
                primary["status"] not in ("collapsed", "ambiguous_action")
                or alternate["status"] != "adapt"
            ):
                continue
            alternate.update(
                checked_action_rows=operations.rows, checked_actions=len(operations.forward)
            )
            if use_action_alternatives:
                fields[key] = dict(alternate, primary=primary)
            else:
                primary["alternative"] = alternate
    required_states = {f["status"] for f in fields.values() if f["required"]}
    if "no_rows" in required_states:
        verdict = "inconclusive"
    elif required_states - {"direct", "adapt"}:
        verdict = "blocked"
    else:
        verdict = "adapt" if "adapt" in required_states else "direct"
    return dict(verdict=verdict, fields=fields)


def select_fields(technique: Technique, args: argparse.Namespace) -> dict[str, bool]:
    families = {f"{t}:{s}" for t, s in technique.logical_families()}
    selectors = {}
    for key in args.group_by + args.optional:
        scope, _, logical = key.partition("/")
        family, sep, action = scope.partition("@")
        if (
            family not in families
            or not logical
            or "/" in logical
            or key in selectors
            or (sep and not re.fullmatch(r"[A-Za-z0-9_-]+", action))
        ):
            raise ValueError("invalid selector")
        selectors[key] = key in args.group_by
    return selectors


def review(args: argparse.Namespace) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    technique = catalog.by_id(args.technique)
    selectors = select_fields(technique, args)
    request = RunRequest(
        technique_id=technique.id,
        seed=args.seed,
        intensity=args.intensity,
        controls="both",
        no_send=True,
    )
    plan = Orchestrator(catalog, Settings()).build_plan(request)
    if plan.truncated or not plan.events:
        raise ValueError("incomplete plan")
    profiles = {
        v: _measure(
            Orchestrator(catalog, Settings(vendor=v)),
            plan.events,
            selectors,
            getattr(args, "use_action_alternatives", False),
        )
        for v in (args.vendor or VENDORS)
    }
    priority = ("inconclusive", "blocked", "adapt", "direct")
    return dict(
        schema="replicant-portability-1",
        scope="Synthetic equality grouping and action filters only",
        technique=technique.id,
        seed=args.seed,
        intensity=args.intensity,
        events=len(plan.events),
        plan_sha256=plan_digest(plan.events),
        transferability=technique.transferability,
        limitation=technique.transferability_note,
        profiles=profiles,
        verdict=min((p["verdict"] for p in profiles.values()), key=priority.index),
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique")
    cli.add_argument("--group-by", action="append", required=True, metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument("--optional", action="append", default=[], metavar="FAMILY[@ACTION]/FIELD")
    cli.add_argument(
        "--use-action-alternatives",
        action="store_true",
        help="Evaluate reviewed action alternatives when they preserve the full family",
    )
    cli.add_argument("--vendor", choices=VENDORS, action="append")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    try:
        data = review(cli.parse_args())
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(
            verdict="inconclusive", reason="Check the preset, logical selectors and CEF rendering."
        )
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"direct": 0, "adapt": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
