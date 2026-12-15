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
"""Ensure coverage state follows the observed run and goes stale on drift."""

import json
import time
from dataclasses import replace
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.composer import compose
from tools.coverage_snapshot import joins, pilot_status, snapshot


@pytest.fixture
def pack(tmp_path):
    catalog = load_catalog(TECHNIQUE_CATALOG)
    orch = Orchestrator(catalog, Settings(manifest_dir=str(tmp_path)))
    result = orch.validate(
        RunRequest(technique_id="REP-001", intensity="low", seed=1337, no_send=True)
    )
    return Path(result.evidence_path)


def test_never_infer_delivery_or_alerts_from_plans(pack):
    now = int(time.time())
    snapshot_data = snapshot(pack.parent, "fortigate", now, 30)
    (row,) = snapshot_data["runs"]
    assert row["generated"] == "pass" and row["received"] == "not_run"
    assert snapshot_data["pilot"] == dict(parsed="not_run", alerted="not_run")
    assert all(snapshot_data["joins"].values())
    assert not snapshot(pack.parent, "checkpoint", now, 30)["runs"]
    assert "age" in snapshot(pack.parent, "fortigate", now + 32 * 86400, 30)["runs"][0]["stale"]
    if json.loads((pack / "replay.json").read_bytes())["schema_version"] == "1.1":
        assert not row["stale"]
        (pack / "telemetry.cef").write_text("drift")
        assert "artifacts" in snapshot(pack.parent, "fortigate", now, 30)["runs"][0]["stale"]
    else:
        assert "unverifiable recipe" in row["stale"]


def test_invalid_identity_is_visible_and_never_reassigned(pack):
    path = pack / "result.json"
    result = json.loads(path.read_text())
    result["technique_id"] = "REP-002"
    path.write_text(json.dumps(result))
    data = snapshot(pack.parent, "fortigate", int(time.time()), 30)
    assert not data["runs"]
    assert data["invalid"] == [pack.name]


def test_scenario_joins_fail_independently():
    catalog = load_catalog(TECHNIQUE_CATALOG)
    orch = Orchestrator(catalog)
    scen = load_scenario_catalog(SCENARIO_CATALOG, catalog).by_id("SCEN-005")
    plan = compose(
        scen,
        catalog.by_id,
        orch.engine,
        1337,
        orch.settings.anchor_epoch,
        orch.entities,
        controls="positive",
    )
    vpn, chain, shares = plan.stages
    wrong_entry = replace(plan, stages=[replace(vpn, top_tunnelip=None), chain, shares])
    wrong_exit = replace(plan, stages=[vpn, chain, replace(shares, top_src_count=1)])
    assert joins(wrong_entry) == dict(vpn_to_path=False, path_to_shares=True)
    assert joins(wrong_exit) == dict(vpn_to_path=True, path_to_shares=False)


def test_stale_pilot_and_benign_failures():
    revision = dict(rule_id="fixture", rule_revision="2", parser_revision="3")
    current = dict(revision=revision, owner="lab")
    side = dict(stage="rule", observed_through=1000)
    result = dict(
        **current,
        verdict="fail",
        positive=dict(**side, run_id="a"),
        negative=dict(**side, run_id="b"),
    )
    baseline = dict(vendor="fortigate", pilot_key="hash")
    row = pilot_status(result, current, "hash", baseline, 1200, 30)
    assert row["parsed"] == "pass" and row["alerted"] == "fail"
    for field in ("rule_revision", "parser_revision"):
        updated = dict(current, revision={**revision, field: "changed"})
        assert pilot_status(result, updated, "hash", baseline, 1200, 30)["alerted"] == "stale"
    assert pilot_status(result, current, "changed", baseline, 1200, 30)["parsed"] == "stale"
    assert pilot_status({}, current, "hash", baseline, 1200, 30)["alerted"] == "inconclusive"
