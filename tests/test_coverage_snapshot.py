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


def test_stale_pilot_and_missed_positive(tmp_path):
    pilot = make_pair(tmp_path)
    current = independent_scope(pilot)
    baseline = dict(
        schema="replicant-coverage-1", vendor="fortigate", pilot_key="hash", as_of=NOW - 4001
    )
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    path = pilot / "positive.json"
    data = json.loads(path.read_bytes())
    data["alerts"] = []
    path.write_text(json.dumps(data))
    row = pilot_status(pilot, current, "hash", NOW, 30)
    assert row["parsed"] == "pass" and row["alerted"] == "fail"
    assert pilot_status(pilot, current, "changed", NOW, 30)["parsed"] == "stale"
    path.write_text("{}")
    assert pilot_status(pilot, current, "hash", NOW, 30)["alerted"] == "inconclusive"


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


@pytest.mark.parametrize("stamp", [None, False, True, -1, "100", 0, 200.5, NOW - 3999])
def test_unusable_baseline_cannot_promote_a_pilot(stamp, tmp_path):
    pilot = make_pair(tmp_path)
    current = independent_scope(pilot)
    baseline = dict(
        schema="replicant-coverage-1", vendor="fortigate", pilot_key="hash", as_of=stamp
    )
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    status = pilot_status(pilot, current, "hash", NOW, 30)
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


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "settle_seconds",
        "clocks_checked",
        "state_isolated",
        "lab",
        "parser",
        "parser_revision",
        "rule_id",
        "rule_revision",
    ],
)
def test_scope_drift_leaves_private_run_files_unopened(tmp_path, monkeypatch, field):
    root = tmp_path / "packs"
    root.mkdir()
    pilot = make_pair(tmp_path)
    current = independent_scope(pilot)
    data = json.loads(current.read_bytes())
    target = data if field in data else data["revision"]
    target[field] = {"settle_seconds": 60, "clocks_checked": False, "state_isolated": False}.get(
        field, "changed"
    )
    current.write_text(json.dumps(data))
    baseline = snapshot(root, "fortigate", NOW - 4001, 30)
    (pilot / "baseline.json").write_text(json.dumps(baseline))

    original = Path.read_bytes
    opened = []

    def track(path):
        if path.parent == pilot:
            opened.append(path.name)
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", track)
    row = snapshot(root, "fortigate", NOW, 30, pilot, current)["pilot"]
    assert row == dict(parsed="stale", alerted="stale", reason="scope")
    assert sorted(opened) == ["current.json", "scope.json"]


def test_coverage_uses_one_copy_of_the_approved_observation_allowance(tmp_path, monkeypatch):
    # Both queries end one second short of the owner-approved allowance.
    root = tmp_path / "packs"
    root.mkdir()
    pilot = make_pair(tmp_path)
    current = independent_scope(pilot)
    recorded = pilot / "scope.json"
    shorter = recorded.read_bytes()
    scope = json.loads(shorter)
    scope["settle_seconds"] += 1
    recorded.write_text(json.dumps(scope))
    current.write_text(json.dumps(scope, indent=2))
    baseline = snapshot(root, "fortigate", NOW - 4001, 30)
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    original = Path.read_bytes
    reads = []

    def replace_after_first_read(path):
        raw = original(path)
        if path in (recorded, current):
            reads.append(path)
        if path == recorded:
            recorded.write_bytes(shorter)
        return raw

    monkeypatch.setattr(Path, "read_bytes", replace_after_first_read)
    row = snapshot(root, "fortigate", NOW, 30, pilot, current)["pilot"]
    assert row == dict(parsed="inconclusive", alerted="inconclusive")
    assert sorted(reads) == sorted([recorded, current])


@pytest.mark.parametrize("tool", ["snapshot", "scorecard", "report"])
def test_stale_scope_does_not_need_the_old_pilot_baseline(tmp_path, monkeypatch, capsys, tool):
    from tests.test_scorecard import check
    from tests.test_validation_report import run

    root = tmp_path / "packs"
    root.mkdir()
    pilot = make_pair(tmp_path)
    current = independent_scope(pilot)
    current.write_text(json.dumps(dict(json.loads(current.read_bytes()), owner="private-value")))
    flags = ["--pilot", str(pilot), "--current-scope", str(current)]
    monkeypatch.setattr(time, "time", lambda: NOW)
    if tool == "report":
        pages = run(root, tmp_path / "out", monkeypatch, capsys, *flags)
        for page in pages:
            assert "Lab rule outcome</dt><dd>Stale</dd>" in page
            assert "RUN-20250616" not in page
        return
    if tool == "scorecard":
        data = check(root, monkeypatch, capsys, *flags)
        assert data["verdict"] == "action_required" and data["next_expiry"] is None
    else:
        monkeypatch.setattr(sys, "argv", ["coverage_snapshot", str(root), *flags])
        assert main() == 0
        data = json.loads(capsys.readouterr().out)
    assert data["pilot"] == dict(parsed="stale", alerted="stale", reason="scope")
