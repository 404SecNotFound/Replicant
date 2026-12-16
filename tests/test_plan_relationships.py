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
"""Keep counts, families and ordering intact while breaking one relationship."""

from collections import defaultdict

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.evaluator import evaluate_plan

ORCH = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings())
PAIRED = (5, 13, 14, 16, 18, 19, 22, 43, 46)
EMBEDDED = (8, 17, 20)


def build(number, intensity="low", seed=7):
    tid = f"REP-{number:03}"
    return ORCH.build_plan(RunRequest(technique_id=tid, intensity=intensity, seed=seed))


def evaluate(plan, seed=7):
    return evaluate_plan(ORCH.validation_contract(plan.technique_id), plan, seed=seed)


@pytest.mark.parametrize("number", PAIRED + EMBEDDED)
@pytest.mark.parametrize("intensity", ["low", "medium", "high"])
def test_relationships_hold_across_presets(number, intensity):
    result = evaluate(build(number, intensity))
    assert result.verdict == "pass", [c for c in result.checks if c.status == "fail"]
    expected = "pass" if number in PAIRED else "not_run"
    assert result.dimensions["negative_control"] == expected
    assert result.dimensions["control_separated"] == expected
    assert result.dimensions["detection"] == "not_run"


@pytest.mark.parametrize("number", PAIRED + EMBEDDED)
def test_positive_relationship_breaks(number):
    plan = build(number)
    rows = [e for e in plan.events if e.control == "positive"]
    if number == 5:
        for event in rows[:20]:
            event.out_bytes = rows[-1].out_bytes
    elif number == 8:
        rows[-1].dst = rows[0].dst
    elif number == 13:
        rows[0].dst = "10.20.40.255"
    elif number == 14:
        rows[1].in_bytes = 100000
    elif number == 16:
        for event in rows:
            event.extra["qname"] = "repeated.invalid"
    elif number == 17:
        rows[-1].src = "10.20.30.255"
    elif number == 18:
        rows[2].dst = rows[1].src
    elif number == 19:
        for event in rows:
            event.dst, event.dpt = "10.20.40.1", 443
    elif number == 20:
        for event in rows[-2:]:
            event.eventtime = rows[-3].eventtime
    elif number == 22:
        rows[1].src = "203.0.113.255"
    elif number == 43:
        for event in rows:
            if event.log_type == "traffic" and event.extra.get("trandisp") == "snat":
                event.src = "10.20.40.255"
    elif number == 46:
        # The second population has a fresh address on a known network.
        for event in plan.events:
            event.control = "negative" if event.control == "positive" else "positive"
    plan.events.sort(key=lambda event: event.eventtime)
    result = evaluate(plan)
    assert result.verdict == "fail_contract"
    if number in PAIRED:
        assert result.dimensions["control_separated"] == "fail_contract"


@pytest.mark.parametrize("number", PAIRED)
def test_benign_relationship_breaks(number):
    plan = build(number)
    rows = [e for e in plan.events if e.control == "negative"]
    if number == 5:
        for event in rows[:20]:
            event.out_bytes = 100
    elif number == 13:
        rows[-1].src = "10.20.30.255"
    elif number == 14:
        for event in rows:
            event.out_bytes = 300
    elif number == 16:
        for i, event in enumerate(rows):
            event.extra["qname"] = f"example-{i}.invalid"
    elif number == 18:
        rows[-2].duser = "other"
    elif number == 19:
        rows[0].dst = "10.20.40.255"
    elif number == 22:
        groups = defaultdict(list)
        for event in rows:
            groups[frozenset((event.src, event.dst))].append(event)
        replay = max(groups.values(), key=len)
        for event, when in zip(replay, [e.eventtime for e in reversed(replay)], strict=True):
            event.eventtime = when
    elif number == 43:
        # Make just the reversed control chronologically valid.
        flow = next(e for e in rows if e.extra.get("trandisp") == "dnat")
        alert = next(e for e in rows if e.dst == flow.dst and e.subtype == "ips")
        outbound = next(e for e in rows if e.src == flow.dst)
        alert.eventtime, outbound.eventtime = outbound.eventtime, alert.eventtime
    elif number == 46:
        rows[0].src = "bad address"
    plan.events.sort(key=lambda event: event.eventtime)
    result = evaluate(plan)
    assert result.verdict == "fail_contract"
    assert result.dimensions["control_separated"] == "fail_contract"


def test_vpn_entry_and_later_identities_both_matter():
    plan = build(18)
    rows = [e for e in plan.events if e.control == "positive"]
    rows[-2].duser = rows[0].duser
    assert evaluate(plan).verdict == "fail_contract"


def test_stage_label_is_not_the_oracle():
    plan = build(22, "high")
    for e in plan.events:
        e.extra.pop("stage", None)
    assert evaluate(plan).dimensions["control_separated"] == "pass"
    first = next(e for e in plan.events if e.control == "positive")
    first.extra["attackid"] = "unknown"
    assert evaluate(plan).verdict == "fail_contract"


def test_dns_cannot_resume_after_https_starts():
    plan = build(17)
    plan.events[1].eventtime = plan.events[-1].eventtime
    plan.events.sort(key=lambda e: e.eventtime)
    assert evaluate(plan).verdict == "fail_contract"


@pytest.mark.parametrize("control", ["positive", "negative"])
def test_rep014_source_port_is_stable_within_each_session(control):
    plan = build(14, "medium", 1337)
    rows = [e for e in plan.events if e.control == control]
    ports = defaultdict(set)
    for event in rows:
        ports[event.session_id].add(event.spt)
    assert len(ports) == 3
    assert all(len(values) == 1 for values in ports.values())


@pytest.mark.parametrize("control", ["positive", "negative"])
@pytest.mark.parametrize("fault", ["split", "missing", "protocol"])
def test_session_relationship_rejects_a_changing_flow(control, fault):
    plan = build(14, seed=1337)
    event = next(e for e in plan.events if e.control == control)
    if fault == "split":
        event.spt = 1024 if event.spt != 1024 else 1025
    elif fault == "protocol":
        event.proto = 17
    else:
        event.spt = None
    assert evaluate(plan, seed=1337).verdict == "fail_contract"
