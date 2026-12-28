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
"""Check how long focused plan and local receipt evidence can still be used."""

import pytest

from tests.test_attack_focus import CHECK, FOCUS, NOW
from tests.test_attack_gaps import at, run
from tools.coverage_snapshot import DAY

LIMIT = "--min-remaining-seconds"
EXPIRY = NOW + 30 * DAY + 1


@pytest.mark.parametrize("seconds,code", [(0, 0), (59, 0), (60, 0), (61, 1)])
def test_boundary_uses_receipt_despite_newer_plan(tmp_path, monkeypatch, capsys, seconds, code):
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="tcp")
    at(tmp_path, monkeypatch, NOW + 120, technique="REP-054")
    monkeypatch.setattr("time.time", lambda: EXPIRY - 60)
    status, data = run(
        tmp_path,
        monkeypatch,
        capsys,
        *FOCUS,
        "--focus",
        "T1074.002",
        LIMIT,
        str(seconds),
        "--warn-days",
        "1",
    )
    check = data["focus_check"]
    assert status == code and data["detection"] == "not_run"
    assert check["current"] == ["REP-054"] and check["gaps"] == {}
    assert check["minimum_remaining_seconds"] == seconds
    assert check["expires_at"] == (None if code else EXPIRY)
    assert check["verdict"] == ("action_required" if code else "current")
    assert check["shortfalls"] == (
        [
            dict(
                technique="REP-054",
                expires_at=EXPIRY,
                seconds_remaining=60,
                short_by_seconds=1,
                expires_first=["receipt"],
            )
        ]
        if code
        else []
    )


def test_deadlines_across_directories_are_sorted_and_ignore_unrelated_pairs(
    tmp_path, monkeypatch, capsys
):
    at(tmp_path, monkeypatch, NOW + 50, technique="REP-011", transport="tcp")
    at(tmp_path / "more", monkeypatch, NOW + 10, technique="REP-046", transport="tcp")
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="tcp")
    monkeypatch.setattr("time.time", lambda: EXPIRY - 1)
    code, data = run(
        tmp_path,
        monkeypatch,
        capsys,
        CHECK,
        "--focus",
        "T1133",
        LIMIT,
        "90",
        "--also-from",
        str(tmp_path / "more"),
    )
    check = data["focus_check"]
    assert code == 1 and check["current"] == ["REP-011", "REP-046"]
    assert [r["technique"] for r in check["shortfalls"]] == ["REP-046", "REP-011"]
    assert [r["short_by_seconds"] for r in check["shortfalls"]] == [79, 39]
    assert all(r["expires_first"] == ["plan", "receipt"] for r in check["shortfalls"])


def test_already_stale_or_missing_are_not_time_shortfalls(tmp_path, monkeypatch, capsys):
    at(tmp_path, monkeypatch, NOW, transport="tcp")
    monkeypatch.setattr("time.time", lambda: EXPIRY)
    code, data = run(tmp_path, monkeypatch, capsys, CHECK, "--focus", "T1133", LIMIT, "0")
    check = data["focus_check"]
    assert code == 1 and check["gaps"] == {"REP-011": "stale", "REP-046": "missing_plan"}
    assert not check["shortfalls"] and not check["current"]


def test_wrong_transport_and_shortfall_are_both_visible(tmp_path, monkeypatch, capsys):
    at(tmp_path, monkeypatch, NOW, transport="udp")
    at(tmp_path, monkeypatch, NOW, technique="REP-046", transport="tcp")
    monkeypatch.setattr("time.time", lambda: EXPIRY - 1)
    code, data = run(tmp_path, monkeypatch, capsys, CHECK, "--focus", "T1133", LIMIT, "2")
    check = data["focus_check"]
    assert code == 1 and check["gaps"] == {"REP-011": "missing_plan"}
    assert [r["technique"] for r in check["shortfalls"]] == ["REP-046"]


@pytest.mark.parametrize("fault", ["future", "unmapped", "invalid"])
def test_uncertain_evidence_withholds_projection(tmp_path, monkeypatch, capsys, fault):
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="tcp")
    flags = []
    if fault == "unmapped":
        flags = ["--focus", "T9999"]
    else:
        pack = at(tmp_path, monkeypatch, EXPIRY + 1, technique="REP-054")
        if fault == "invalid":
            (pack / "result.json").write_text("{}")
    monkeypatch.setattr("time.time", lambda: EXPIRY - 1)
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS, LIMIT, "10", *flags)
    check = data["focus_check"]
    assert code == 2 and "shortfalls" not in check and check["expires_at"] is None


@pytest.mark.parametrize(
    "flags",
    [
        [],
        ["--focus", "TA0009"],
        [CHECK],
        [*FOCUS, LIMIT, "5"],
        [*FOCUS, "--write-suite", "private-out.yaml"],
    ],
)
def test_policy_needs_one_read_only_focused_decision(tmp_path, monkeypatch, capsys, flags):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    monkeypatch.chdir(evidence)
    code, data = run(evidence, monkeypatch, capsys, *flags, LIMIT, "10")
    assert code == 2 and data["verdict"] == "inconclusive" and not list(evidence.iterdir())


def test_negative_duration_is_rejected(tmp_path, monkeypatch, capsys):
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS, LIMIT, "-1")
    assert code == 2 and data["verdict"] == "inconclusive"
