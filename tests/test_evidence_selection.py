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
"""Keep a stale latest measurement visible across local planning tools."""

from datetime import UTC, datetime

import pytest

from tests.test_attack_gaps import generate, run
from tests.test_scorecard import check
from tools import refresh_plan

NOW = 1800000000


def capture(root, monkeypatch, at, *, transport="tcp", drop=False):
    with monkeypatch.context() as ctx:
        ctx.setattr(
            "replicant.core.orchestrator.now_dubai_iso",
            lambda: datetime.fromtimestamp(at, UTC).isoformat(),
        )
        return generate(root, transport=transport, drop=drop)


@pytest.mark.parametrize("delta", [0, 1])
def test_latest_drift_blocks_older_or_tied_receipt(tmp_path, monkeypatch, capsys, delta):
    capture(tmp_path, monkeypatch, NOW - 20)
    drift = capture(tmp_path, monkeypatch, NOW - 20 + delta)
    (drift / "REPORT.md").write_text("private-value")
    later_plan = capture(tmp_path, monkeypatch, NOW - 10, transport=None)
    monkeypatch.setattr("time.time", lambda: NOW)
    code, backlog = run(tmp_path, monkeypatch, capsys, "--seed", "1337", "--intensity", "low")
    assert code == 0
    row = backlog["entries"][0]
    assert row["technique"] == "REP-011" and row["priority"] == "stale"
    assert row["plan"]["run"] == later_plan.name and row["plan"]["status"] == "pass"
    assert row["receipt"]["run"] == drift.name and row["receipt"]["reasons"] == ["artifacts"]
    score = check(tmp_path, monkeypatch, capsys, "--technique", "REP-011")
    assert score["entries"][0]["receipt"]["run"] == drift.name
    planner = refresh_plan.plan(tmp_path, "fortigate", NOW, 30)
    assert planner["verdict"] == "action_required"
    [pending] = planner["refresh"]
    assert pending["history"][0]["run"] == drift.name
    assert pending["argv"][-4:] == ["--tier", "ingest", "--transport", "tcp"]
    assert [r["run"] for r in planner["current"]] == [later_plan.name]


@pytest.mark.parametrize("delta", [0, 1])
def test_drift_after_a_pass_is_not_a_missing_receipt(tmp_path, monkeypatch, capsys, delta):
    capture(tmp_path, monkeypatch, NOW - 5, transport=None)
    stale = capture(tmp_path, monkeypatch, NOW - 5 + delta, transport=None)
    (stale / "telemetry.cef").write_text("private-value")
    planner = refresh_plan.plan(tmp_path, "fortigate", NOW, 30)
    assert len(planner["refresh"]) == 1 and not planner["current"]
    monkeypatch.setattr("time.time", lambda: NOW)
    path = tmp_path / "pending.yaml"
    code, backlog = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path))
    assert code == 0 and backlog["totals"]["stale"] == 1
    assert "REP-011" not in path.read_text()


def test_same_second_failure_precedes_stale_and_pass(tmp_path, monkeypatch, capsys):
    stale = capture(tmp_path, monkeypatch, NOW)
    (stale / "telemetry.json").write_text("private-value")
    bad = capture(tmp_path, monkeypatch, NOW, drop=True)
    capture(tmp_path, monkeypatch, NOW)
    monkeypatch.setattr("time.time", lambda: NOW)
    _, backlog = run(tmp_path, monkeypatch, capsys)
    row = backlog["entries"][0]
    assert row["receipt"]["run"] == bad.name and row["priority"] == "failed"
    assert row["plan"]["status"] == "stale"
    planner = refresh_plan.plan(tmp_path, "fortigate", NOW, 30)
    assert not planner["current"] and not planner["refresh"]
    [item] = planner["investigate"]
    assert item["run"] == bad.name and "argv" not in item
