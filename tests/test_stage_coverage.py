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
"""Stage coverage uses actual stage membership even when event windows overlap."""

import json
import sys
from collections import Counter

import pytest

from replicant.config.settings import Settings
from replicant.core.models import load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.composer import compose
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH


@pytest.mark.parametrize("duration", [None, 3600])
def test_stage_indices_match_controls_and_leave_events_untouched(duration):
    catalog = load_catalog(TECHNIQUE_CATALOG)
    orch = Orchestrator(catalog, Settings())
    scenario = load_scenario_catalog(SCENARIO_CATALOG, catalog).by_id("SCEN-005")
    args = (scenario, catalog.by_id, orch.engine, 1337, DEFAULT_ANCHOR_EPOCH, orch.entities)
    plain = compose(*args, controls="both", duration_s=duration)
    indexed = compose(*args, controls="both", duration_s=duration, track_stages=True)
    assert plain.stage_indices is None and indexed.stage_indices
    assert plan_digest(plain.events) == plan_digest(indexed.events)
    counts = Counter(
        (i, e.control) for i, e in zip(indexed.stage_indices, indexed.events, strict=True)
    )
    for stage in indexed.stages:
        assert counts[stage.index, "positive"] == stage.event_count
        assert counts[stage.index, "negative"] == stage.negative_count
    assert all("stage" not in e.model_dump() for e in indexed.events)


@pytest.fixture
def demo(monkeypatch):
    from tools import stage_coverage as board

    catalog = load_catalog(TECHNIQUE_CATALOG)
    scenarios = load_scenario_catalog(SCENARIO_CATALOG, catalog)
    scenarios.scenarios = scenarios.scenarios[2:]
    monkeypatch.setattr(board, "load_scenario_catalog", lambda *_: scenarios)
    monkeypatch.setattr(Orchestrator, "_emit", lambda *_: pytest.fail("no output"))
    return board, scenarios


def run(demo, tmp_path, monkeypatch, capsys, code=0):
    board, _ = demo
    directory = tmp_path / "review"
    monkeypatch.setattr(sys, "argv", ["stage_coverage", "--out", str(directory)])
    assert board.main() == code
    assert not capsys.readouterr().err
    data = json.loads((directory / "stages.json").read_bytes())
    html = (directory / "index.html").read_text()
    assert data["delivery"] == data["detection"] == "not_run"
    assert data["seed"] == 1337 and data["controls"] == "both"
    assert "10.20." not in html and "<script" not in html
    return data["scenarios"], html


def test_count_actual_planned_mapping_gaps(demo, tmp_path, monkeypatch, capsys):
    scenarios, html = run(demo, tmp_path, monkeypatch, capsys)
    vpn = scenarios["SCEN-003"]["stages"][2]
    assert not vpn["declares_negative"] and vpn["parser_only"] and not vpn["issues"]
    staging, bulk = scenarios["SCEN-004"]["stages"]
    assert staging["joins"] == ["staging_pivot"]
    assert bulk["negative"] == 240 and bulk["positive"] == 240
    assert bulk["gaps"]["checkpoint"] == {"traffic:forward/externalId": 480}
    assert bulk["gaps"]["paloalto"] == {"traffic:forward/FTNTFGTduration": 480}
    path = scenarios["SCEN-005"]["stages"][1]
    assert "lateral_entry" in path["joins"]
    assert not any(path["gaps"].values())
    assert html.count("<details ") == 9 and "Parser only" in html
    assert "replicant scenario show SCEN-004" in html
    assert "default-src 'none'" in html


def test_missing_control_stays_visible(demo, tmp_path, monkeypatch, capsys):
    from replicant.scenario.engine import ScenarioEngine

    original = ScenarioEngine.plan

    def broken(self, technique, *args, **kwargs):
        plan = original(self, technique, *args, **kwargs)
        if technique.id == "REP-005":
            plan.events[:] = [e for e in plan.events if e.control == "positive"]
        return plan

    monkeypatch.setattr(ScenarioEngine, "plan", broken)
    scenarios, html = run(demo, tmp_path, monkeypatch, capsys, code=1)
    assert scenarios["SCEN-004"]["stages"][1]["issues"] == ["missing_negative"]
    assert "Missing negative" in html


def test_escape_text_and_refuse_existing_output(demo, tmp_path, monkeypatch, capsys):
    board, scenarios = demo
    scenarios.scenarios[0].name = "<script>alert(1)</script>"
    _, html = run(demo, tmp_path, monkeypatch, capsys)
    assert "&lt;script&gt;" in html
    assert board.main() == 2 and "alert" not in capsys.readouterr().err
    assert (tmp_path / "review/index.html").read_text() == html


@pytest.mark.parametrize("fault", ["missing", "short", "misattributed"])
def test_reject_inconsistent_stage_provenance(demo, tmp_path, monkeypatch, capsys, fault):
    board, _ = demo

    def broken(*args, **kwargs):
        plan = compose(*args, **kwargs)
        if fault == "missing":
            plan.stage_indices = None
        elif fault == "short":
            plan.stage_indices.pop()
        else:
            # SCEN-003 includes two stages of VPN traffic in the same family.
            first = plan.stage_indices.index(2)
            plan.stage_indices[first] = 1
        return plan

    monkeypatch.setattr(board, "compose", broken)
    out = tmp_path / "review"
    monkeypatch.setattr(sys, "argv", ["stage_coverage", "--out", str(out)])
    assert board.main() == 2 and not out.exists()
    assert "Traceback" not in capsys.readouterr().err
