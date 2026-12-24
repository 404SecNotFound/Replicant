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
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.composer import compose
from tests.test_rep001_pilot import NOW, independent_scope, make_pair
from tools.coverage_snapshot import joins, main, pilot_status, snapshot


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
    side = dict(stage="rule", started=850, ended=950, observed_through=1000)
    result = dict(
        **current,
        verdict="fail",
        positive=dict(**side, run_id="a"),
        negative=dict(**side, run_id="b"),
    )
    baseline = dict(schema="replicant-coverage-1", vendor="fortigate", pilot_key="hash", as_of=800)
    row = pilot_status(result, current, "hash", baseline, 1200, 30)
    assert row["parsed"] == "pass" and row["alerted"] == "fail"
    for field in ("rule_revision", "parser_revision"):
        updated = dict(current, revision={**revision, field: "changed"})
        assert pilot_status(result, updated, "hash", baseline, 1200, 30)["alerted"] == "stale"
    assert pilot_status(result, current, "changed", baseline, 1200, 30)["parsed"] == "stale"
    assert pilot_status({}, current, "hash", baseline, 1200, 30)["alerted"] == "inconclusive"


def test_pilot_age_starts_at_the_earliest_run_end_even_with_later_queries(tmp_path):
    pilot = make_pair(tmp_path)
    root = tmp_path / "empty"
    root.mkdir()
    start = NOW - 4000
    ended = start + 900
    baseline = snapshot(root, "fortigate", start - 1, 1)

    def read(now):
        (pilot / "baseline.json").write_text(json.dumps(baseline))
        return snapshot(root, "fortigate", now, 1, pilot, independent_scope(pilot))["pilot"]

    current = read(ended + 86400)
    assert current["parsed"] == current["alerted"] == "pass"
    assert current["observed"] == ended + 120
    assert current["ended"] == ended
    expired = read(ended + 86401)
    assert expired["parsed"] == expired["alerted"] == "stale"
    assert expired["reason"] == "age"
    baseline["as_of"] = start + 1
    late = read(NOW)
    assert late["alerted"] == "stale" and late["reason"] == "baseline"


@pytest.mark.parametrize("stamp", [None, False, True, -1, "100", 0, 200.5, 851])
def test_unusable_baseline_cannot_promote_a_pilot(stamp):
    current = dict(revision=dict(rule_id="x", rule_revision="2", parser_revision="3"), owner="lab")
    side = dict(stage="rule", started=850, ended=950, observed_through=1000)
    result = dict(
        **current,
        verdict="pass",
        positive=dict(**side, run_id="a"),
        negative=dict(**side, run_id="b"),
    )
    baseline = dict(
        schema="replicant-coverage-1", vendor="fortigate", pilot_key="hash", as_of=stamp
    )
    status = pilot_status(result, current, "hash", baseline, 1200, 30)
    assert status["alerted"] == status["parsed"] == "stale"
    assert status["reason"] == "baseline"


@pytest.mark.parametrize("kind", ["direct", "symlink", "hardlink", "missing"])
@pytest.mark.parametrize("tool", ["snapshot", "scorecard", "report"])
def test_require_separate_current_scope(tmp_path, kind, tool, monkeypatch, capsys):
    from tests.test_scorecard import check
    from tests.test_validation_report import run

    root = tmp_path / "packs"
    root.mkdir()
    pilot = make_pair(tmp_path)
    baseline = snapshot(root, "fortigate", NOW - 4001, 30)
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    recorded = pilot / "scope.json"
    scope = pilot / "private-value"
    if kind == "direct":
        scope = recorded
    elif kind == "symlink":
        scope.symlink_to(recorded)
    elif kind == "hardlink":
        scope.hardlink_to(recorded)
    flags = ["--pilot", str(pilot), "--current-scope", str(scope)]
    monkeypatch.setattr(time, "time", lambda: NOW)
    if tool == "scorecard":
        check(root, monkeypatch, capsys, *flags, code=2)
    elif tool == "report":
        out = tmp_path / "out"
        run(root, out, monkeypatch, capsys, *flags, expected=2)
        assert not out.exists()
    else:
        monkeypatch.setattr(sys, "argv", ["coverage_snapshot", str(root), *flags])
        assert main() == 2
        output = capsys.readouterr()
        assert not output.out and str(pilot) not in output.err


def test_invalid_scope_does_not_dump_private_values(tmp_path, monkeypatch, capsys):
    scope = tmp_path / "private.json"
    scope.write_text(json.dumps({"owner": ["private-owner-example"]}))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "coverage_snapshot",
            str(tmp_path),
            "--pilot",
            str(tmp_path),
            "--current-scope",
            str(scope),
        ],
    )
    assert main() == 2
    output = capsys.readouterr()
    assert not output.out
    assert "Cannot build coverage snapshot" in output.err
    assert "private-owner-example" not in output.err


@pytest.mark.parametrize("name", ["baseline", "scope", "current"])
def test_ambiguous_pilot_inputs_cannot_certify_coverage(tmp_path, name, monkeypatch, capsys):
    pilot = make_pair(tmp_path)
    root = tmp_path / "empty"
    root.mkdir()
    baseline = snapshot(root, "fortigate", NOW - 4001, 30)
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    scope = pilot / "current.json"
    scope.write_bytes((pilot / "scope.json").read_bytes())
    path = pilot / f"{name}.json"
    field = "pilot_key" if name == "baseline" else "owner"
    path.write_text('{"' + field + '":"private-value",' + path.read_text()[1:])
    monkeypatch.setattr(
        sys,
        "argv",
        ["coverage_snapshot", str(root), "--pilot", str(pilot), "--current-scope", str(scope)],
    )
    assert main() == 2
    output = capsys.readouterr()
    assert not output.out and "private-value" not in output.err


@pytest.mark.parametrize(("file", "key"), [("manifest", "status"), ("result", "verdict")])
def test_exclude_conflicting_local_verdicts(pack, file, key):
    path = pack / f"{file}.json"
    token = f'"{key}":'
    path.write_text(path.read_text().replace(token, f'{token}"fail_no_events", {token}', 1))
    data = snapshot(pack.parent, "fortigate", int(time.time()), 30)
    assert data["invalid"] == [pack.name] and not data["runs"]


def test_incomplete_send_record_cannot_promote_coverage(tmp_path):
    pilot = make_pair(tmp_path)
    root = tmp_path / "empty"
    root.mkdir()
    (pilot / "baseline.json").write_text(json.dumps(snapshot(root, "fortigate", NOW - 4001, 1)))
    path = pilot / "positive.manifest.json"
    data = json.loads(path.read_bytes())
    del data["send_stats"]["bytes"]
    path.write_text(json.dumps(data))
    row = snapshot(root, "fortigate", NOW, 1, pilot, independent_scope(pilot))["pilot"]
    assert row["parsed"] == row["alerted"] == "inconclusive"
