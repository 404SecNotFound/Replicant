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
"""The catalog gate must fail closed when paired scenarios change."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.core.models import load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG

ROOT = Path(__file__).parents[1]


@pytest.fixture
def subset(monkeypatch):
    from tools import scenario_gate as gate

    scenarios = load_scenario_catalog(SCENARIO_CATALOG, load_catalog(TECHNIQUE_CATALOG))
    policy = json.loads(gate.POLICY.read_bytes())
    assert set(policy["scenarios"]) == {s.id for s in scenarios.scenarios}
    scenarios.scenarios = [scenarios.by_id(s) for s in ("SCEN-003", "SCEN-004", "SCEN-005")]
    policy["scenarios"] = {s.id: policy["scenarios"][s.id] for s in scenarios.scenarios}
    monkeypatch.setattr(gate, "load_scenario_catalog", lambda *_: scenarios)
    monkeypatch.setattr(Orchestrator, "run_scenario", lambda *_: pytest.fail("must never send"))
    return policy


def run(policy, tmp_path, monkeypatch, capsys, code):
    from tools import scenario_gate

    file = tmp_path / "policy.json"
    file.write_text(policy if isinstance(policy, str) else json.dumps(policy))
    monkeypatch.setattr(sys, "argv", ["scenario_gate", "--policy", str(file)])
    assert scenario_gate.main() == code
    out = capsys.readouterr()
    assert not out.err and "private" not in out.out and "10.20." not in out.out
    result = json.loads(out.out)
    assert result["delivery"] == result["detection"] == "not_run"
    return result


def test_paired_plans_include_declared_exceptions(subset, tmp_path, monkeypatch, capsys):
    data = run(subset, tmp_path, monkeypatch, capsys, 0)
    assert data["verdict"] == "match" and not data["differences"]
    assert data["events"] == 2207 + 565 + 379
    assert data["scenarios"]["SCEN-003"]["stages"][2]["declares_negative"] is False
    assert data["scenarios"]["SCEN-004"]["stages"][1]["negative"] == 240


@pytest.mark.parametrize(
    "fault", ["handoff", "counts", "truncated", "digest", "declared", "order", "tactics"]
)
def test_each_kind_of_drift_is_visible(subset, tmp_path, monkeypatch, capsys, fault):
    build = Orchestrator.build_scenario_plan

    def change(self, request, scenarios):
        plan = build(self, request, scenarios)
        if request.scenario_id == "SCEN-005":
            if fault == "handoff":
                plan.stages[-1].top_src = None
            if fault == "counts":
                plan.stages[1].negative_count -= 1
                plan.stages[0].negative_count += 1
            if fault == "truncated":
                plan.stages[0].truncated = True
            if fault == "digest":
                plan.events[-1].eventtime += 1
            if fault == "declared":
                plan.stages[1].negative_count = 0
            if fault == "order":
                plan.stages.reverse()
            if fault == "tactics":
                plan.stages[-1].tactics = []
        return plan

    monkeypatch.setattr(Orchestrator, "build_scenario_plan", change)
    data = run(subset, tmp_path, monkeypatch, capsys, 1)
    assert data["verdict"] == "drift"
    assert {d["scenario"] for d in data["differences"]} == {"SCEN-005"}
    expected = {
        "handoff": "lateral_handoff",
        "counts": "negative",
        "truncated": "truncated",
        "digest": "plan_sha256",
        "declared": "missing_negative",
        "order": "technique_id",
        "tactics": "covered_tactics",
    }
    assert expected[fault] in json.dumps(data["differences"])


def test_review_is_exhaustive(subset, tmp_path, monkeypatch, capsys):
    scenarios = subset["scenarios"]
    scenarios["SCEN-999"] = scenarios.pop("SCEN-003")
    scenarios["SCEN-004"]["stages"].pop()
    data = run(subset, tmp_path, monkeypatch, capsys, 1)
    assert {d["scenario"] for d in data["differences"]} == {"SCEN-003", "SCEN-004", "SCEN-999"}


@pytest.mark.parametrize("fault", ["bool", "extra", "seed", "duplicate", "joins", "hash"])
def test_malformed_policy_is_inconclusive(subset, tmp_path, monkeypatch, capsys, fault):
    row = subset["scenarios"]["SCEN-004"]
    if fault == "bool":
        row["stages"][0]["positive"] = True
    if fault == "extra":
        row["allow"] = "private"
    if fault == "seed":
        subset["seed"] = 7
    if fault == "joins":
        del row["joins"]["vpn_pivot"]
    if fault == "hash":
        row["plan_sha256"] = "abc"
    if fault == "duplicate":
        subset = '{"seed":1337,' + json.dumps(subset)[1:]
    assert run(subset, tmp_path, monkeypatch, capsys, 2)["verdict"] == "inconclusive"


def test_scenarios_run_on_pull_requests():
    workflow = yaml.safe_load((ROOT / ".github/workflows/offline-regression.yml").read_text())
    [step] = [
        s
        for s in workflow["jobs"]["regression"]["steps"]
        if "python -m tools.scenario_gate" in s.get("run", "")
    ]
    assert "if" not in step and not step.get("continue-on-error")
    assert "set -o pipefail" in step["run"] and "| tee out/scenario-gate.json" in step["run"]
