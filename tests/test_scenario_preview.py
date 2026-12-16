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
"""Control availability is a property of each planned stage, even on a partial run."""

import json

import pytest

from replicant.cli.app import main
from replicant.config.settings import Settings
from replicant.core.models import ScenarioRunRequest, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.engine import ScenarioEngine

CATALOG = load_catalog(TECHNIQUE_CATALOG)
SCENARIOS = load_scenario_catalog(SCENARIO_CATALOG, CATALOG)


def preview(capsys, *args, code=0):
    assert main(["scenario", "show", "SCEN-005", "--seed", "1337", "--json", *args]) == code
    captured = capsys.readouterr()
    assert not captured.err and "10.20." not in captured.out
    data = json.loads(captured.out)
    assert data["delivery"] == data["detection"] == "not_run"
    assert data["scenario"] == "SCEN-005" and len(data["plan_sha256"]) == 64
    return data


@pytest.mark.parametrize("mode", ["both", "positive", "negative"])
def test_stage_counts_and_tactic_scope(mode, monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("a scenario preview must never invoke output")

    monkeypatch.setattr(Orchestrator, "run_scenario", unexpected)
    monkeypatch.setattr(Orchestrator, "_emit", unexpected)
    data = preview(capsys, "--controls", mode)
    coverage = data["coverage"]
    rows = coverage["stage_controls"]
    assert coverage["control_verdict"] == "complete"
    assert [r["positive"] for r in rows] == ([0, 0, 0] if mode == "negative" else [95, 9, 67])
    assert [r["negative"] for r in rows] == ([0, 0, 0] if mode == "positive" else [120, 9, 79])
    assert all(r["declares_negative"] and not r["issues"] for r in rows)
    assert bool(coverage["covered_tactics"]) == (mode != "negative")
    assert data["planned_event_count"] == sum(r["positive"] + r["negative"] for r in rows)


def test_negative_runs_do_not_claim_positive_coverage(tmp_path):
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path)))
    result = orch.run_scenario(
        ScenarioRunRequest(scenario_id="SCEN-003", controls="negative", no_send=True, seed=1337),
        SCENARIOS,
    )
    coverage = result.manifest.coverage
    assert not coverage["covered_tactics"]
    assert coverage["control_verdict"] == "complete"
    vpn = coverage["stage_controls"][2]
    assert vpn["technique_id"] == "REP-011" and not vpn["declares_negative"]
    assert vpn["negative"] == vpn["positive"] == 0 and vpn["issues"] == []
    assert result.manifest.negative_event_count == sum(
        r["negative"] for r in coverage["stage_controls"]
    )
    text = result.advisory_path.read_text()
    assert "Covered: none" in text and "not declared" in text


@pytest.mark.parametrize("fault", ["missing_negative", "missing_positive", "truncated"])
def test_one_bad_stage_cannot_hide_in_the_total(fault, monkeypatch, capsys):
    plan = ScenarioEngine.plan

    def mutate(self, technique, *args, **kwargs):
        built = plan(self, technique, *args, **kwargs)
        if technique.id == "REP-052":
            if fault == "truncated":
                built.truncated = True
            else:
                built.events = [e for e in built.events if "missing_" + e.control != fault]
        return built

    monkeypatch.setattr(ScenarioEngine, "plan", mutate)
    coverage = preview(capsys, "--controls", "both", code=1)["coverage"]
    assert coverage["control_verdict"] == "incomplete"
    rows = coverage["stage_controls"]
    assert [r["issues"] for r in rows] == [[], [], [fault]]
    assert rows[0]["negative"] and rows[0]["positive"]
    assert main(["scenario", "show", "SCEN-005", "--controls", "both"]) == 1
    assert fault in capsys.readouterr().out


def test_preview_matches_written_manifest_with_overrides(tmp_path, capsys):
    data = preview(
        capsys,
        "--controls",
        "both",
        "--intensity",
        "low",
        "--duration",
        "6h",
        "--anchor",
        "1800000000",
    )
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path)))
    result = orch.run_scenario(
        ScenarioRunRequest(
            scenario_id="SCEN-005",
            seed=1337,
            no_send=True,
            controls="both",
            intensity_override="low",
            duration="6h",
            anchor_epoch=1800000000,
        ),
        SCENARIOS,
    )
    manifest = json.loads(result.manifest_path.read_bytes())
    assert data["coverage"] == manifest["coverage"]
    assert data["planned_event_count"] == manifest["planned_event_count"]
    assert data["seed"] == 1337 and data["anchor_epoch"] == 1800000000
    assert all(r["intensity"] == "low" for r in data["coverage"]["stage_controls"])


@pytest.mark.parametrize("flags", [["--seed", "-1"], ["--duration", "bad"], ["--anchor", "bad"]])
def test_bad_preset_does_not_produce_json(flags, capsys):
    assert main(["scenario", "show", "SCEN-005", "--json", *flags]) == 1
    output = capsys.readouterr()
    assert not output.out and "preview refused" in output.err


def test_stopped_run_does_not_reduce_planned_controls(tmp_path):
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path)))
    result = orch.run_scenario(
        ScenarioRunRequest(scenario_id="SCEN-005", seed=1337, controls="both", no_send=True),
        SCENARIOS,
        on_event=lambda *_: orch.stop(),
    )
    manifest = json.loads(result.manifest_path.read_bytes())
    assert manifest["partial"] and manifest["status"] == "stopped"
    assert manifest["total_event_count"] == 1
    assert manifest["coverage"]["control_verdict"] == "complete"
    assert manifest["planned_event_count"] == 379 and manifest["negative_event_count"] == 208
    assert sum(r["negative"] for r in manifest["coverage"]["stage_controls"]) == 208


def test_empty_negative_selection_is_incomplete(monkeypatch, capsys):
    plan = ScenarioEngine.plan

    def positives_only(self, *args, **kwargs):
        built = plan(self, *args, **kwargs)
        built.events = [e for e in built.events if e.control == "positive"]
        return built

    monkeypatch.setattr(ScenarioEngine, "plan", positives_only)
    data = preview(capsys, "--controls", "negative", code=1)
    assert not data["planned_event_count"]
    assert not data["coverage"]["covered_tactics"]
    assert all(r["issues"] == ["missing_negative"] for r in data["coverage"]["stage_controls"])


def test_zero_anchor_is_preserved(capsys):
    data = preview(capsys, "--anchor", "0")
    assert data["anchor_epoch"] == 0
