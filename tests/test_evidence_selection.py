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


def test_review_across_directories_keeps_full_history_and_no_private_paths(
    tmp_path, monkeypatch, capsys
):
    from tests.test_validation_report import run as pages

    first, second, third = (tmp_path / name for name in ("old", "private-value", "latest"))
    a = capture(first, monkeypatch, NOW - 30)
    b = capture(second, monkeypatch, NOW - 20, drop=True)
    c = capture(third, monkeypatch, NOW - 10, transport=None)
    monkeypatch.setattr("time.time", lambda: NOW)
    more = ["--also-from", str(second), "--also-from", str(third)]
    args = ["--technique", "REP-011", "--history-days", "1"]
    report = check(first, monkeypatch, capsys, *args, *more)
    assert report == check(
        third, monkeypatch, capsys, *args, "--also-from", str(first), "--also-from", str(second)
    )
    row = report["entries"][0]
    assert row["receipt"]["run"] == b.name and row["status"] == "failed"
    assert row["plan"]["run"] == c.name
    assert report["history"]["totals"]["regression"] == 1
    code, backlog = run(first, monkeypatch, capsys, *more)
    assert code == 0 and backlog["entries"][0]["receipt"]["run"] == b.name
    brief, detail = pages(first, tmp_path / "reports", monkeypatch, capsys, *more)
    assert "2 passed · 1 failed" in brief
    assert all(pack.name in detail for pack in (a, b, c))


def test_combined_refresh_retains_replaced_runs(tmp_path, monkeypatch, capsys):
    import json
    import sys

    from tools import coverage_snapshot

    old = capture(tmp_path / "old", monkeypatch, NOW - 31 * 86400, transport=None)
    new = capture(tmp_path / "new", monkeypatch, NOW - 1, transport=None)
    monkeypatch.setattr("time.time", lambda: NOW)
    for tool in (coverage_snapshot, refresh_plan):
        monkeypatch.setattr(
            sys, "argv", ["review", str(old.parent), "--also-from", str(new.parent)]
        )
        capsys.readouterr()
        assert tool.main() == 0
        output = capsys.readouterr()
        assert str(tmp_path) not in output.out + output.err
        result = json.loads(output.out)
        if tool is coverage_snapshot:
            assert [r["run"] for r in result["runs"]] == [new.name, old.name]
        else:
            assert not result["refresh"]
            assert result["current"][0]["history"][0]["run"] == old.name


@pytest.mark.parametrize(
    "tool", ["coverage_snapshot", "attack_gaps", "scorecard", "refresh_plan", "validation_report"]
)
def test_conflicting_run_ids_stop_review_before_output(tmp_path, tool, monkeypatch, capsys):
    import shutil
    import sys
    from importlib import import_module

    pack = generate(tmp_path / "old")
    other = tmp_path / "private-value"
    copy = shutil.copytree(pack, other / pack.name)
    (copy / "result.json").write_text("{}")
    output = tmp_path / "output"
    options = []
    if tool == "validation_report":
        options = ["--out", str(output)]
    if tool in ("attack_gaps", "refresh_plan"):
        options = ["--write-suite", str(output)]
    monkeypatch.setattr(sys, "argv", [tool, str(pack.parent), "--also-from", str(other), *options])
    capsys.readouterr()
    assert import_module("tools." + tool).main() == 2
    captured = capsys.readouterr()
    assert "private-value" not in captured.out + captured.err and not output.exists()


@pytest.mark.parametrize("kind", ["missing", "file", "same", "alias"])
def test_invalid_directory_never_returns_partial_history(tmp_path, monkeypatch, capsys, kind):
    root = tmp_path / "original"
    root.mkdir()
    extra = tmp_path / "private-value"
    if kind == "file":
        extra.write_text("")
    elif kind == "same":
        extra = root
    elif kind == "alias":
        extra.symlink_to(root, target_is_directory=True)
    result = check(root, monkeypatch, capsys, "--also-from", str(extra), code=2)
    assert "entries" not in result


@pytest.mark.parametrize("tool", ["coverage_snapshot", "attack_gaps"])
def test_repeated_scope_cannot_replace_earlier_choice(tmp_path, tool, monkeypatch, capsys):
    import sys
    from importlib import import_module

    monkeypatch.setattr(
        sys, "argv", [tool, str(tmp_path), "--vendor", "checkpoint", "--vendor", "fortigate"]
    )
    assert import_module("tools." + tool).main() == 2
    assert '"runs"' not in capsys.readouterr().out
