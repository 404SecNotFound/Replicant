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
"""Exercise synthetic asset lookups independently of the control labels."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.entities.model import EntityConfig, EntityModel
from replicant.evidence.replay import replay_evidence
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.evaluator import evaluate_plan

ORCH = Orchestrator(load_catalog(TECHNIQUE_CATALOG))
CASES = (6, 12, 23, 24, 28, 52, 54)


def build(tid, intensity="medium", seed=1337):
    return ORCH.build_plan(RunRequest(technique_id=f"REP-{tid:03}", intensity=intensity, seed=seed))


def check(plan, entities=ORCH.entities):
    result = evaluate_plan(
        ORCH.validation_contract(plan.technique_id), plan, seed=1337, entities=entities
    )
    assert result.dimensions["detection"] == "not_run"
    assert len([c for c in result.checks if c.id == "control-separated"]) == 1
    return result


@pytest.mark.parametrize("tid", CASES)
@pytest.mark.parametrize("intensity", ("low", "medium", "high"))
def test_roles_require_evidence(tid, intensity):
    plan = build(tid, intensity)
    assert check(plan, None).dimensions["control_separated"] == "not_run"
    result = check(plan)
    assert result.verdict == "pass"
    expected = "not_run" if tid == 12 and intensity == "low" else "pass"
    assert result.dimensions["control_separated"] == expected


@pytest.mark.parametrize("tid", CASES)
def test_different_role_same_behavior_is_rejected(tid):
    plan = build(tid)
    neg = [e for e in plan.events if e.control == "negative"]
    for e in neg:
        if tid in (6, 12, 23):
            e.dst = ORCH.entities.adversary_external[0]
        elif tid == 24:
            if e.dpt == 8080:
                e.dst = ORCH.entities.internal_hosts[0]
            else:
                e.src = ORCH.entities.internal_hosts[0]
        elif tid == 54:
            e.dst = ORCH.entities.internal_hosts[0]
        else:
            e.src = ORCH.entities.internal_hosts[0]
    result = check(plan)
    assert result.verdict == "fail_contract"
    assert result.dimensions["negative_control"] == "fail_contract"


@pytest.mark.parametrize("tid", CASES)
def test_role_alone_never_proves_behavior(tid):
    plan = build(tid)
    pos = [e for e in plan.events if e.control == "positive"]
    if tid == 6:
        pos[-1].src = ORCH.entities.internal_hosts[0]
    elif tid == 12:
        pos[-1].eventtime = pos[0].eventtime
    elif tid == 23:
        pos[-1].eventtime += 1
    elif tid == 24:
        pos[1].out_bytes = 1
    elif tid == 28:
        pos[-1].duser = "other"
    else:
        pos[0].in_bytes = pos[0].out_bytes * 2
    plan.events.sort(key=lambda e: e.eventtime)
    result = check(plan)
    assert result.verdict == "fail_contract"
    assert result.dimensions["control_separated"] == "fail_contract"


@pytest.mark.parametrize("servers", [[], ORCH.entities.internal_hosts[:1]])
def test_missing_or_ambiguous_server_roles_are_unmeasured(servers):
    result = check(build(52), replace(ORCH.entities, server_hosts=servers))
    assert result.dimensions["control_present"] == "pass"
    assert result.dimensions["control_separated"] == "not_run"


def test_relay_role_precedes_the_draw_even_on_a_collision_seed():
    plan = build(24, seed=593)
    inbound = [e for e in plan.events if e.dpt == 8080]
    for e in inbound:
        assert (e.dst == ORCH.entities.internal_hosts[-1]) == (e.control == "negative")
    assert check(plan).dimensions["negative_control"] == "pass"


def test_nondefault_synthetic_subnets_work():
    entities = EntityModel.build(
        EntityConfig(internal_subnet="172.19.0.0/24", server_subnet="172.20.0.0/28")
    )
    orch = Orchestrator(ORCH.catalog, entities=entities)
    plan = orch.build_plan(RunRequest(technique_id="REP-052"))
    assert check(plan, entities).dimensions["control_separated"] == "pass"
    assert check(plan).dimensions["control_separated"] == "fail_contract"


@pytest.mark.parametrize("tier", ("plan", "ingest"))
def test_orchestration_and_replay_record_role_drift(tmp_path, tier):
    settings = Settings(manifest_dir=str(tmp_path))
    orch = Orchestrator(ORCH.catalog, settings)
    result = orch.validate(
        RunRequest(technique_id="REP-028", no_send=True), tier=tier, ingest_transport="tcp"
    )
    assert result.dimensions["control_separated"] == "pass"
    path = Path(result.evidence_path)
    assert b"Synthetic inventory" not in (path / "telemetry.cef").read_bytes()
    recipe = path / "replay.json"
    data = json.loads(recipe.read_bytes())
    assert data["component_sha256"]["role_checks"]
    assert replay_evidence(path, ORCH.catalog, settings).changed_components == []
    data["component_sha256"]["synthetic_roles"] = "different"
    recipe.write_text(json.dumps(data))
    replay = replay_evidence(path, ORCH.catalog, settings)
    assert replay.matches and replay.changed_components == ["synthetic_roles"]


@pytest.mark.parametrize(
    "tid,role",
    [
        (6, "known_destination"),
        (24, "approved_proxy"),
        (28, "management"),
        (52, "distribution_server"),
        (54, "backup_server"),
    ],
)
def test_scoped_lookup_matches_the_default_role_before_generation(tid, role, monkeypatch, capsys):
    import csv
    import sys

    from tools.asset_roles import main

    monkeypatch.setattr(sys, "argv", ["asset_roles", f"REP-{tid:03}"])
    main()
    data = capsys.readouterr().out
    reader = csv.DictReader(data.splitlines())
    assert reader.fieldnames == ["technique", "address", "role"]
    entries = list(reader)
    assert {r["role"] for r in entries} == {role}
    lookup = {r["address"] for r in entries}
    rows = build(tid, seed=593).events
    if tid == 24:
        rows = [e for e in rows if e.dpt == 8080]

    def key(e):
        return e.dst if tid in (6, 24, 54) else e.src

    assert all(key(e) in lookup for e in rows if e.control == "negative")
    assert any(key(e) not in lookup for e in rows if e.control == "positive")
    assert not lookup.intersection(ORCH.entities.adversary_external)
