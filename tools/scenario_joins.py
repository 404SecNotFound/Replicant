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
"""Validate the reference links for SCEN-001 through SCEN-003 before scoring a parser."""

from __future__ import annotations

from collections import Counter

from replicant.core.models import Catalog, EventRecord
from replicant.scenario.composer import ComposedPlan


class Inconclusive(ValueError):
    """Only fixed diagnostics can leave the private input boundary."""


PRESETS = {
    "SCEN-001": [("REP-003", "medium"), ("REP-001", "low"), ("REP-005", "high")],
    "SCEN-002": [("REP-002", "medium"), ("REP-008", "medium"), ("REP-004", "high")],
    "SCEN-003": [
        ("REP-009", "medium"),
        ("REP-007", "medium"),
        ("REP-011", "medium"),
        ("REP-001", "low"),
    ],
}


def groups(plan: ComposedPlan, catalog: Catalog) -> dict[str, set[int]]:
    """Use actual stage membership, including controls that overlap later stages."""
    if (
        plan.stage_indices is None
        or len(plan.stage_indices) != len(plan.events)
        or [(s.technique_id, s.intensity) for s in plan.stages] != PRESETS[plan.scenario_id]
    ):
        raise Inconclusive("unexpected scenario stages")
    chain: list[list[int]] = [[] for _ in plan.stages]
    benign: list[list[int]] = [[] for _ in plan.stages]
    last = None
    for line, (stage, event) in enumerate(zip(plan.stage_indices, plan.events, strict=True), 1):
        if not 0 <= stage < len(chain) or (last is not None and event.eventtime < last):
            raise Inconclusive("broken stage membership or event order")
        last = event.eventtime
        (chain if event.control == "positive" else benign)[stage].append(line)
    for s, pos, neg in zip(plan.stages, chain, benign, strict=True):
        declared = catalog.by_id(s.technique_id).emits_foil
        if (
            s.truncated
            or not pos
            or len(pos) != s.event_count
            or len(neg) != s.negative_count
            or bool(neg) != declared
        ):
            raise Inconclusive("missing or unexpected stage controls")
    events = [[plan.events[i - 1] for i in group] for group in chain]
    if any(a[-1].eventtime >= b[0].eventtime for a, b in zip(events, events[1:], strict=False)):
        raise Inconclusive("positive stages must be strictly ordered")
    if plan.scenario_id == "SCEN-003":
        _credential_join(plan, events)
        ips, spray, login, callback = map(set, chain)
        result = {
            "ips_to_spray": ips | spray,
            "spray_to_login": spray | login,
            "assignment_to_callback": login | callback,
        }
    else:
        if any(e.src != plan.victim for rows in events for e in rows):
            raise Inconclusive("positive stages lost the shared source")
        first, middle, end = chain
        if plan.scenario_id == "SCEN-001":
            _egress_join(plan, events, benign)
            result = {
                "discovery_to_callback": set(first + middle),
                "callback_to_egress": set(middle + end),
            }
        else:
            _dns_join(plan, events, benign)
            result = {
                "scan_to_contact": set(first + middle),
                "contact_to_dns": set(middle[-3:] + end),
            }
    result["benign"] = {i for group in benign for i in group}
    if len(result["benign"]) != plan.negative_count:
        raise Inconclusive("inconsistent control count")
    return result


def _egress_join(
    plan: ComposedPlan, events: list[list[EventRecord]], benign: list[list[int]]
) -> None:
    sweep, callback, bulk = events
    controls = [plan.events[i - 1] for i in benign[2]]
    if not (
        all(e.dst and e.dpt for e in sweep + callback + bulk)
        and len({e.dst for e in sweep}) == len(sweep) > 1
        and len({e.dpt for e in sweep}) == 1
        and all(e.dst == plan.adversary and e.out_bytes for e in callback + bulk)
        and len(bulk) == len(controls) == 240
        and all(e.src != plan.victim for e in controls)
        and [(e.eventtime, e.dst, e.dpt, e.out_bytes) for e in bulk[-60:]]
        == [(e.eventtime, e.dst, e.dpt, e.out_bytes) for e in controls[-60:]]
        and sum(e.out_bytes or 0 for e in bulk[:180])
        < sum(e.out_bytes or 0 for e in controls[:180])
    ):
        raise Inconclusive("broken discovery, callback or transfer reference")


def _dns_join(plan: ComposedPlan, events: list[list[EventRecord]], benign: list[list[int]]) -> None:
    scan, contacts, dns = events
    known = Counter(e.dst for e in contacts[:-3])
    novel = [e.dst for e in contacts[-3:]]
    controls = [plan.events[i - 1] for i in benign[2]]
    if not (
        all(e.dst and e.dpt for e in scan + contacts)
        and len({e.dst for e in scan}) == 1
        and len({e.dpt for e in scan}) == len(scan) > 1
        and len(known) == 5
        and set(known.values()) == {14}
        and len(set(novel)) == 3
        and not known.keys() & set(novel)
        and novel[0] == plan.adversary
        and contacts[-4].eventtime < contacts[-3].eventtime
        and len(dns) == len(controls) == 96000
        and len({e.dst for e in dns}) == 1
        and all(
            a.dst
            and a.eventtime == b.eventtime
            and a.src == b.src
            and a.dst == b.dst
            and a.dpt == b.dpt == 53
            and a.extra.get("qname")
            and b.extra.get("qname")
            for a, b in zip(dns, controls, strict=True)
        )
        and len({e.extra["qname"] for e in dns}) > len({e.extra["qname"] for e in controls})
    ):
        raise Inconclusive("broken contact history or DNS controls")


def _credential_join(plan: ComposedPlan, events: list[list[EventRecord]]) -> None:
    ips, spray, login, callback = events
    users = {e.duser for e in spray}
    if not (
        all(e.src == plan.adversary for e in ips + spray)
        and all(e.dst and e.dpt for e in ips)
        and all(e.action == "ssl-login-fail" and e.duser for e in spray)
        and all(
            e.action == "tunnel-up" and e.duser in users and e.extra.get("tunnelip") == plan.victim
            for e in login
        )
        and len({e.duser for e in login}) == 1
        and all(e.src == plan.victim and e.dst == plan.adversary for e in callback)
    ):
        raise Inconclusive("broken credential, VPN assignment or callback reference")
