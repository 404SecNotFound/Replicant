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
"""Rank unavailable catalog signals and test Check Point flow grouping offline."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.contract import load_contracts
from replicant.validation.evaluator import _value
from replicant.validation.sources.file import event_epoch, parse_cef_line

_GUIDANCE = {
    "externalId": "Obtain a native session ID for joins. Review flow checks for grouping only.",
    "FTNTFGTduration": "Verify elapsed duration and units. Event spacing can omit idle time.",
    "FTNTFGTxid": "Request a DNS transaction ID. Session IDs cannot establish DNS pairs.",
    "FTNTFGTqtype": "Check a DNS log with explicit query type. Names alone cannot recover it.",
    "cnt": "Confirm the IPS aggregation count. Counting records can understate occurrences.",
}
_FLOW = ("src", "spt", "dst", "dpt", "proto")


@dataclass
class _IdleRange:
    """A new group starts only when the gap on a directional flow exceeds T."""

    last: dict[tuple[str, ...], tuple[int, int]] = field(default_factory=dict)
    seen: set[int] = field(default_factory=set)
    minimum: int = 0
    maximum: int | None = None
    same: int = 0
    different: int = 0
    impossible: int | None = None
    invalid: int | None = None
    clock: int = 0

    def observe(self, line: int, flow: tuple[str, ...], epoch: int, session: int) -> None:
        if epoch < self.clock:
            self.invalid = self.invalid or line
        self.clock = epoch
        prior = self.last.get(flow)
        if prior is not None and prior[1] == session:
            self.same += 1
            self.minimum = max(self.minimum, epoch - prior[0])
        else:
            # A-B-A on one tuple or a session moving to a second tuple
            # cannot be recovered by any idle timeout.
            if session in self.seen:
                self.impossible = self.impossible or line
            if prior is not None:
                self.different += 1
                limit = epoch - prior[0] - 1
                if self.maximum is None or limit < self.maximum:
                    self.maximum = limit
        if self.maximum is not None and self.minimum > self.maximum:
            self.impossible = self.impossible or line
        self.last[flow] = (epoch, session)
        self.seen.add(session)

    def result(self) -> dict[str, Any]:
        if self.invalid:
            status = "invalid"
        elif self.impossible:
            status = "impossible"
        else:
            status = "feasible" if self.same or self.different else "unconstrained"
        return dict(
            status=status,
            same_session=self.same,
            different_session=self.different,
            min_seconds=self.minimum if status == "feasible" else None,
            max_seconds=self.maximum if status == "feasible" else None,
            first_fault_line=self.invalid or self.impossible,
        )


def _flow_check(
    orch: Orchestrator, events: list[EventRecord]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Test both directions across all families and both controls together."""
    idle = _IdleRange()
    forward: dict[int, tuple[str, ...]] = {}
    reverse: dict[tuple[str, ...], int] = {}
    first = None
    fault = None
    rows = 0
    for line, event in enumerate(events, 1):
        session = event.session_id
        if session is None:
            idle.invalid = idle.invalid or line
            continue
        rows += 1
        record = parse_cef_line(orch.render_line(event))
        flow = tuple(record.get(key, "") for key in _FLOW)
        expected = tuple(_value(event, key) for key in _FLOW)
        if (
            record["device_vendor"] != "Check Point"
            or None in expected
            or not all(flow)
            or flow != tuple(map(str, expected))
        ):
            reason = "invalid"
            idle.invalid = idle.invalid or line
        else:
            try:
                epoch = event_epoch(record)
            except ValueError:
                epoch = None
            if epoch is None or epoch != event.eventtime:
                idle.invalid = idle.invalid or line
            else:
                idle.observe(line, flow, epoch, session)
            splits = forward.setdefault(session, flow) != flow
            merges = reverse.setdefault(flow, session) != session
            if not splits and not merges:
                continue
            reason = "split" if splits else "collapsed"
        if first is None:
            fault, first = reason, line
    flow_result = dict(
        rows=rows,
        sessions=len(forward),
        flows=len(reverse),
        status=fault or ("singletons" if len(forward) == rows else "preserved"),
        first_fault_line=first,
    )
    return flow_result, idle.result()


def review(args: argparse.Namespace) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    contracts = load_contracts(catalog)
    planner = Orchestrator(catalog, Settings())
    ids = sorted(set(args.technique or [t.id for t in catalog.techniques]))
    profiles = {v: Orchestrator(catalog, Settings(vendor=v)) for v in (args.vendor or VENDORS)}
    affected: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    flows = {}
    idle = {}
    plans = {}
    for tid in ids:
        technique = catalog.by_id(tid)
        axes = contracts.by_id(tid).measurable_axes
        keys = sorted(set(technique.cef_fields_held + technique.cef_fields_varied))
        plan = planner.build_plan(
            RunRequest(
                technique_id=tid,
                seed=args.seed,
                intensity=args.intensity,
                controls="both",
                no_send=True,
            )
        )
        counts: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        positive = set()
        for event in plan.events:
            fields = counts[event.log_type, event.subtype]
            for key in keys:
                if _value(event, key) is not None:
                    fields[key] += 1
                    if event.control == "positive":
                        positive.add(key)
        if (
            plan.truncated
            or not keys
            or not plan.events
            or positive != set(keys)
            or set(counts) != set(technique.logical_families())
        ):
            raise ValueError("incomplete plan")
        plans[tid] = dict(events=len(plan.events), plan_sha256=plan_digest(plan.events))
        for vendor, orch in profiles.items():
            for (kind, subtype), counter in sorted(counts.items()):
                for key, n in sorted(counter.items()):
                    native = orch.profile.detection_field_name(key, log_type=kind, subtype=subtype)
                    if native is not None:
                        continue
                    affected[vendor, key].append(
                        dict(
                            technique=tid,
                            family=f"{kind}:{subtype}",
                            planned=n,
                            axes=[a.id for a in axes if key == a.field or key in a.group_by],
                        )
                    )
                    if vendor == "checkpoint" and key == "externalId" and tid not in flows:
                        flows[tid], idle[tid] = _flow_check(orch, plan.events)

    priorities: list[dict[str, Any]] = []
    for (vendor, key), rows in affected.items():
        priorities.append(
            dict(
                vendor=vendor,
                field=key,
                planned=sum(r["planned"] for r in rows),
                techniques=sorted({r["technique"] for r in rows}),
                axis_techniques=sorted({r["technique"] for r in rows if r["axes"]}),
                affected=rows,
                guidance=_GUIDANCE.get(key, "Verify field semantics in the native parser."),
            )
        )
    priorities.sort(
        key=lambda row: (
            -len(row["axis_techniques"]),
            -len(row["techniques"]),
            -row["planned"],
            row["vendor"],
            row["field"],
        )
    )
    return dict(
        schema="replicant-mapping-gaps-1",
        scope="Planned signals and declared mappings only",
        seed=args.seed,
        intensity=args.intensity,
        vendors=sorted(profiles),
        plans=plans,
        priorities=priorities,
        gap_count=sum(len(rows) for rows in affected.values()),
        flow_keys=_FLOW,
        flow_checks=flows,
        idle_checks=idle,
        verdict="gaps" if priorities else "clear",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--technique", action="append", help="Restrict to a catalog ID (repeatable)")
    cli.add_argument("--vendor", choices=VENDORS, action="append")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    try:
        data = review(cli.parse_args())
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(verdict="inconclusive", reason="Check the preset, catalog and CEF rendering.")
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"clear": 0, "gaps": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
