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
"""Check every change to the selected plan and receipt, including short regressions."""

import json
from pathlib import Path

import pytest
import yaml

from tests.test_attack_gaps import generate
from tests.test_scorecard import check, ended
from tools import coverage_snapshot, scorecard

DAY = 86400
ARGS = ["--technique", "REP-011", "--seed", "1337", "--intensity", "low"]
HISTORY = ["--history-days", "3", "--max-days", "2", "--warn-days", "1"]


def test_expiry_at_start_rechecks_the_last_valid_second(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    now = ended(pack) + 5 * DAY + 1
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now)
    assert data["history"]["opening"]["REP-011"]["plan"] == "expiring"
    assert data["history"]["totals"] == {"expiry": 1}

    def reject(*args):
        raise ValueError("inconsistent verdict")

    monkeypatch.setattr(coverage_snapshot, "_check_result", reject)
    check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now, code=2)


def test_recheck_expired_tcp_and_exact_boundary(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path, transport="tcp")
    end = ended(pack)
    now = end + 2 * DAY + 1
    current = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY[2:], now=now)
    report = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now)
    history = report.pop("history")
    assert report == current
    assert history["since"] == now - 3 * DAY
    assert history["totals"] == {"initial": 2, "warning": 2, "expiry": 2}
    assert pack.name not in json.dumps(history)
    for key in ("plan", "receipt"):
        elapsed = history["durations"]["REP-011"][key]
        assert elapsed == {
            "seconds": {
                "not_run": DAY - 1,
                "pass": DAY + 1,
                "expiring": DAY,
                "failed": 0,
                "stale": 0,
            },
            "gap_seconds": DAY - 1,
            "gap_count": 1,
            "longest_gap_seconds": DAY - 1,
            "open_gap_since": now,
        }
        changes = [c for c in history["changes"] if c["check"] == key]
        assert [(c["at"], c["before"], c["after"]) for c in changes] == [
            (end, "not_run", "pass"),
            (end + DAY + 1, "pass", "expiring"),
            (now, "expiring", "stale"),
        ]
    assert report["totals"] == {"stale": 1}

    # The old snapshot skipped these consistency checks once a pack aged out.
    def reject(*args):
        raise ValueError("private-value")

    monkeypatch.setattr(coverage_snapshot, "_check_result", reject)
    bad = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now, code=2)
    assert "history" not in bad and bad["invalid"] == [pack.name]


def test_profile_drift_never_becomes_a_historical_pass(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    (pack / "REPORT.md").write_text("private-value")
    now = ended(pack) + 2 * DAY + 10
    report = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now)
    [event] = report["history"]["changes"]
    assert event["after"] == "stale"
    assert report["entries"][0]["plan"]["reasons"] == ["age", "artifacts"]


def test_unknown_history_or_clock_does_not_return_partial_trends(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    for days, now in [(0, ended(pack)), (91, ended(pack)), (1, ended(pack) - 1)]:
        data = check(
            tmp_path, monkeypatch, capsys, *ARGS, "--history-days", str(days), now=now, code=2
        )
        assert "history" not in data
    (pack / "result.json").write_text('{"invalid":true}')
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, code=2)
    assert "history" not in data


def row(at, receipt="pass", **kwargs):
    return (
        dict(
            technique="REP-011",
            run="z",
            ended=at,
            seed=1337,
            intensity="low",
            tier="ingest",
            transport="tcp",
            generated="pass",
            received=receipt,
            stale=[],
            reason=None,
        )
        | kwargs
    )


def report_with(rows, now, tmp_path, monkeypatch, capsys, code=0):
    def fake(*args, **kwargs):
        return dict(runs=rows, invalid=[], pilot=dict(parsed="not_run", alerted="not_run"))

    monkeypatch.setattr(scorecard, "snapshot", fake)
    return check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, now=now, code=code)


@pytest.mark.parametrize("reverse", [True, False])
def test_same_day_regression_survives_ties_filtering_and_recovery(
    tmp_path, monkeypatch, capsys, reverse
):
    t = 10 * DAY
    rows = [
        row(t - 100),
        row(t),
        row(t, "fail_no_events", run="a"),
        row(t + 1, tier="plan", transport="none", received="not_run"),
        row(t + 2, seed=2),
        row(t + 3, transport="udp"),
        row(t + 4, intensity="high"),
        row(t + 5, reason="nonstandard validation settings"),
        row(t + 6),
    ]
    if reverse:
        rows.reverse()
    data = report_with(rows, t + 3 * DAY, tmp_path, monkeypatch, capsys, code=1)
    h = data["history"]
    assert h["opening"] == {"REP-011": {"plan": "pass", "receipt": "pass"}}
    assert data["outside_scope"] == 4
    assert [(c["at"], c["check"], c["kind"]) for c in h["changes"][:2]] == [
        (t, "receipt", "regression"),
        (t + 6, "receipt", "recovery"),
    ]
    assert h["totals"] == {"regression": 1, "recovery": 1, "warning": 2, "expiry": 2}
    current = report_with(rows, t + 10, tmp_path, monkeypatch, capsys)
    assert current["history"]["totals"] == {"initial": 2, "regression": 1, "recovery": 1}
    assert current["verdict"] == "current"
    durations = h["durations"]["REP-011"]
    assert durations["plan"]["seconds"]["failed"] == 0
    receipt = durations["receipt"]
    assert receipt["seconds"]["failed"] == 6
    assert receipt["gap_count"] == 2
    assert receipt["gap_seconds"] == DAY - 1
    assert receipt["longest_gap_seconds"] == DAY - 7
    assert receipt["open_gap_since"] == t + 2 * DAY + 7
    recovered = current["history"]["durations"]["REP-011"]["receipt"]
    assert recovered["seconds"]["failed"] == 6
    assert recovered["open_gap_since"] is None


def test_replacement_on_deadline_suppresses_obsolete_expiry(tmp_path, monkeypatch, capsys):
    t = 10 * DAY
    rows = [row(t), row(t + 2 * DAY + 1)]
    data = report_with(rows, t + 2 * DAY + 1, tmp_path, monkeypatch, capsys)
    assert data["history"]["totals"] == {"initial": 2, "warning": 2, "renewal": 2}
    assert data["next_expiry"] == t + 4 * DAY + 2


def test_only_a_new_plan_cannot_repair_a_failed_receipt(tmp_path, monkeypatch, capsys):
    t = 10 * DAY
    rows = [
        row(t),
        row(t + 1, "fail_no_events"),
        row(t + 2, tier="plan", transport="none", received="not_run"),
    ]
    data = report_with(rows, t + 2, tmp_path, monkeypatch, capsys, code=1)
    assert data["totals"] == {"failed": 1}
    assert data["history"]["totals"] == {"initial": 2, "regression": 1}
    assert data["history"]["changes"][-1]["after"] == "fail_no_events"


def test_empty_history_has_no_invented_observations(tmp_path, monkeypatch, capsys):
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY)
    assert data["history"]["opening"] == {"REP-011": {"plan": "not_run", "receipt": "not_run"}}
    for elapsed in data["history"]["durations"]["REP-011"].values():
        assert elapsed["seconds"]["not_run"] == elapsed["gap_seconds"] == 3 * DAY
        assert elapsed["gap_count"] == 1 and elapsed["open_gap_since"] == data["history"]["since"]
    assert data["history"]["changes"] == []
    assert data["history"]["totals"] == {}
    assert data["local_detection"] == "not_run"


def test_failure_aging_into_stale_is_one_gap_clipped_to_the_window(tmp_path, monkeypatch, capsys):
    start = 10 * DAY
    rows = [
        row(start - 10, "fail_no_events"),
        row(start + 2 * DAY + 5, "fail_partial"),
        row(start + 2 * DAY + 10),
    ]
    data = report_with(rows, start + 3 * DAY, tmp_path, monkeypatch, capsys)
    duration = data["history"]["durations"]["REP-011"]["receipt"]
    assert duration["seconds"] == {
        "not_run": 0,
        "pass": DAY - 10,
        "expiring": 0,
        "failed": 2 * DAY - 4,
        "stale": 14,
    }
    assert duration["longest_gap_seconds"] == duration["gap_seconds"] == 2 * DAY + 10
    assert duration["gap_count"] == 1 and duration["open_gap_since"] is None


def test_renewal_at_expiry_preserves_continuous_pass(tmp_path, monkeypatch, capsys):
    start = 10 * DAY
    rows = [row(start), row(start + 2 * DAY + 1)]
    data = report_with(rows, start + 3 * DAY, tmp_path, monkeypatch, capsys)
    for duration in data["history"]["durations"]["REP-011"].values():
        assert duration["seconds"]["pass"] + duration["seconds"]["expiring"] == 3 * DAY
        assert (
            duration["gap_count"] == duration["gap_seconds"] == duration["longest_gap_seconds"] == 0
        )
        assert duration["open_gap_since"] is None


def test_history_workflow_uses_advance_warnings():
    wf = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )
    [step] = [s for s in wf["jobs"]["regression"]["steps"] if "tools.scorecard" in s.get("run", "")]
    assert "--history-days 30" in step["run"] and "--warn-days 7" in step["run"]
