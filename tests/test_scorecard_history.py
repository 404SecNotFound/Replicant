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


def report_with(rows, now, tmp_path, monkeypatch, capsys, code=0, extra=()):
    def fake(*args, **kwargs):
        return dict(runs=rows, invalid=[], pilot=dict(parsed="not_run", alerted="not_run"))

    monkeypatch.setattr(scorecard, "snapshot", fake)
    return check(tmp_path, monkeypatch, capsys, *ARGS, *HISTORY, *extra, now=now, code=code)


@pytest.mark.parametrize(("maximum", "code"), [(5, 1), (6, 0)])
def test_gap_limit_uses_longest_recovered_receipt_gap(tmp_path, monkeypatch, capsys, maximum, code):
    start = 10 * DAY
    now = start + 3 * DAY
    rows = [
        row(start - 1),
        row(start + 100, "fail_no_events"),
        row(start + 101, tier="plan", transport="none", received="not_run"),
        row(start + 106),
        row(now - 10, "fail_partial"),
        row(now - 7),
    ]
    # Keep evidence current across the full three-day window.
    rows.append(row(start + DAY + 1))
    latest = report_with(rows, now, tmp_path, monkeypatch, capsys)
    assert "gap_check" not in latest["history"] and "current_verdict" not in latest
    data = report_with(
        rows,
        now,
        tmp_path,
        monkeypatch,
        capsys,
        code=code,
        extra=("--max-gap-seconds", str(maximum)),
    )
    assert data["current_verdict"] == latest["verdict"] == "current"
    assert data["totals"] == {"current": 1}
    assert data["entries"] == latest["entries"]
    assert data["history"]["durations"]["REP-011"]["receipt"]["gap_seconds"] == 9
    assert data["history"]["gap_check"] == dict(
        maximum=maximum,
        observed=6,
        passed=code == 0,
        violations=(
            [dict(technique="REP-011", check="receipt", longest_gap_seconds=6)] if code else []
        ),
    )


def test_gap_limit_preserves_current_failures_and_reports_all_gaps(tmp_path, monkeypatch, capsys):
    args = ["--technique", "REP-001", "--history-days", "1", "--max-gap-seconds"]
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *args, "0")
    assert data["current_verdict"] == "action_required"
    assert data["history"]["gap_check"]["violations"] == [
        dict(technique=technique, check=check_name, longest_gap_seconds=DAY)
        for technique in ("REP-001", "REP-011")
        for check_name in ("plan", "receipt")
    ]
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *args, str(DAY))
    assert data["history"]["gap_check"]["passed"] is True
    assert data["verdict"] == "action_required"


@pytest.mark.parametrize(
    "args",
    [
        ["--max-gap-seconds", "0"],
        ["--history-days", "1", "--max-gap-seconds", "-1"],
        ["--history-days", "1", "--max-gap-seconds", "0", "--max-gap-seconds", "10"],
        ["--history-days", "3", "--history-days", "1"],
        ["--max-days", "1", "--max-days", "30"],
        ["--seed", "3"],
        ["--intensity", "high"],
        ["--transport", "udp", "--transport", "tcp"],
        ["--vendor", "fortigate", "--vendor", "fortigate"],
        ["--warn-days", "0", "--warn-days", "7"],
    ],
)
def test_ambiguous_scorecard_policy_has_no_history(tmp_path, monkeypatch, capsys, args):
    result = check(tmp_path, monkeypatch, capsys, *ARGS, *args, code=2)
    assert result["verdict"] == "inconclusive" and "history" not in result


def test_unusable_clock_has_no_gap_decision(tmp_path, monkeypatch, capsys):
    now = 10 * DAY
    result = report_with(
        [row(now + 1)], now, tmp_path, monkeypatch, capsys, code=2, extra=("--max-gap-seconds", "0")
    )
    assert "history" not in result and "current_verdict" not in result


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


@pytest.mark.parametrize(("total", "count", "code"), [(9, 2, 0), (8, 2, 1), (9, 1, 1), (8, 1, 1)])
def test_recurring_gap_limits_include_recoveries_without_double_counting(
    tmp_path, monkeypatch, capsys, total, count, code
):
    start = 10 * DAY
    now = start + 3 * DAY
    rows = [
        row(start - 1),
        row(start + 100, "fail_no_events"),
        row(start + 101, "fail_partial"),
        row(start + 102, tier="plan", transport="none", received="not_run"),
        row(start + 106),
        row(start + DAY + 1),
        row(now - 10, "fail_partial"),
        row(now - 7),
    ]
    out = tmp_path / "no-rerun.yaml"
    report = report_with(
        rows,
        now,
        tmp_path,
        monkeypatch,
        capsys,
        code=code,
        extra=(
            "--max-gap-seconds",
            "6",
            "--max-total-gap-seconds",
            str(total),
            "--max-gap-count",
            str(count),
            "--write-suite",
            str(out),
        ),
    )
    assert report["current_verdict"] == "current"
    history = report["history"]
    assert history["gap_check"]["passed"] and history["gap_check"]["observed"] == 6
    for name, metric, maximum, observed in (
        ("total_gap_check", "gap_seconds", total, 9),
        ("gap_count_check", "gap_count", count, 2),
    ):
        assert history[name] == dict(
            maximum=maximum,
            observed=observed,
            passed=maximum >= observed,
            violations=(
                []
                if maximum >= observed
                else [{"technique": "REP-011", "check": "receipt", metric: observed}]
            ),
        )
    assert report["suite"]["status"] == "empty" and not out.exists()


def test_recurring_limits_use_only_elapsed_time_in_each_selected_check(
    tmp_path, monkeypatch, capsys
):
    now = 10 * DAY
    args = ("--max-total-gap-seconds", "0", "--max-gap-count", "0")
    rows = [row(now - 3 * DAY), row(now - DAY), row(now, "fail_no_events")]
    report = report_with(rows, now, tmp_path, monkeypatch, capsys, code=1, extra=args)
    assert report["current_verdict"] == "action_required"
    for key in ("gap_count_check", "total_gap_check"):
        assert report["history"][key]["observed"] == 0 and report["history"][key]["passed"]
    assert "gap_check" not in report["history"]


@pytest.mark.parametrize(
    ("flag", "name", "value"),
    [
        ("--max-gap-count", "gap_count_check", 1),
        ("--max-total-gap-seconds", "total_gap_check", DAY),
    ],
)
def test_recurring_limit_per_check_includes_initial_missing_time(
    tmp_path, monkeypatch, capsys, flag, name, value
):
    args = ("--history-days", "1", "--technique", "REP-018", flag, "0")
    result = check(tmp_path, monkeypatch, capsys, *ARGS, *args)
    decision = result["history"][name]
    assert decision["observed"] == value and not decision["passed"]
    assert [(v["technique"], v["check"]) for v in decision["violations"]] == [
        (t, c) for t in ("REP-011", "REP-018") for c in ("plan", "receipt")
    ]


@pytest.mark.parametrize("flag", ["--max-total-gap-seconds", "--max-gap-count"])
@pytest.mark.parametrize("problem", ["no_window", "negative", "repeated", "invalid_pack"])
def test_recurring_limit_needs_unambiguous_history(tmp_path, monkeypatch, capsys, flag, problem):
    args = [flag, "-1" if problem == "negative" else "0"]
    if problem != "no_window":
        args.extend(HISTORY)
    if problem == "repeated":
        args.extend([flag, "1"])
    if problem == "invalid_pack":
        (tmp_path / "RUN-20261220T000000Z-abcdef").mkdir()
    data = check(tmp_path, monkeypatch, capsys, *ARGS, *args, code=2)
    assert data["verdict"] == "inconclusive" and "history" not in data
    assert "current_verdict" not in data
