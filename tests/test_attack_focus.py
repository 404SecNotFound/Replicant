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
"""A focused decision requires every mapped local plan and receipt."""

import pytest

from tests.test_attack_gaps import at, generate, run
from tools.coverage_snapshot import DAY

CHECK = "--require-current-focus"
FOCUS = (CHECK, "--focus", "TA0009")
NOW = 1800000000


def test_overlap_counts_once_and_preserves_unrelated_inventory(tmp_path, monkeypatch, capsys):
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="udp")
    at(tmp_path, monkeypatch, NOW + 5, technique="REP-054")
    at(tmp_path, monkeypatch, NOW + 3, transport="udp", drop=True)
    monkeypatch.setattr("time.time", lambda: NOW + 30 * DAY)
    code, data = run(
        tmp_path,
        monkeypatch,
        capsys,
        *FOCUS,
        "--focus",
        "T1074.002",
        "--focus",
        "TA0009",
        "--transport",
        "udp",
        "--warn-days",
        "1",
    )
    assert code == 0 and data["detection"] == "not_run"
    assert data["totals"]["failed"] == 1 and data["totals"]["expiring"] == 1
    assert data["focus_check"] == dict(
        verdict="current",
        matches={"TA0009": ["REP-054"], "T1074.002": ["REP-054"]},
        current=["REP-054"],
        gaps={},
        uncertain_runs=[],
        expires_at=NOW + 30 * DAY + 1,
    )
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS, "--transport", "udp")
    assert code == 0 and data["focus_check"]["expires_at"] == NOW + 30 * DAY + 1
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS)
    assert code == 1 and data["focus_check"]["gaps"] == {"REP-054": "missing_receipt"}


def test_partial_mapping_cannot_pass_or_borrow_another_seed(tmp_path, monkeypatch, capsys):
    generate(tmp_path, transport="tcp")
    generate(tmp_path, technique="REP-046", transport="tcp", seed=42)
    code, data = run(tmp_path, monkeypatch, capsys, CHECK, "--focus", "T1133")
    check = data["focus_check"]
    assert code == 1 and check["verdict"] == "action_required"
    assert check["matches"] == {"T1133": ["REP-011", "REP-046"]}
    assert check["current"] == ["REP-011"] and check["expires_at"] is None
    assert check["gaps"] == {"REP-046": "missing_plan"}


@pytest.mark.parametrize("issue", ["expired", "drift", "failure"])
def test_plan_cannot_replace_a_required_receipt(tmp_path, monkeypatch, capsys, issue):
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="tcp")
    if issue != "expired":
        pack = at(
            tmp_path / "more",
            monkeypatch,
            NOW + 1,
            technique="REP-054",
            transport="tcp",
            drop=issue == "failure",
        )
        if issue == "drift":
            (pack / "REPORT.md").write_text("private-value")
    at(tmp_path / "more", monkeypatch, NOW + 2, technique="REP-054")
    monkeypatch.setattr("time.time", lambda: NOW + 30 * DAY + 1 if issue == "expired" else NOW + 3)
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS, "--also-from", str(tmp_path / "more"))
    assert code == 1 and data["focus_check"]["expires_at"] is None
    assert data["focus_check"]["gaps"] == {"REP-054": "failed" if issue == "failure" else "stale"}


@pytest.mark.parametrize("problem", ["unmapped", "invalid", "future"])
def test_unreliable_inventory_never_grants_a_deadline(tmp_path, monkeypatch, capsys, problem):
    at(tmp_path, monkeypatch, NOW, technique="REP-054", transport="tcp")
    extra = []
    if problem == "unmapped":
        extra = ["--focus", "T9999"]
    else:
        bad = at(tmp_path, monkeypatch, NOW + 1, technique="REP-054")
        if problem == "invalid":
            (bad / "result.json").write_text("{}")
    monkeypatch.setattr("time.time", lambda: NOW)
    code, data = run(tmp_path, monkeypatch, capsys, *FOCUS, *extra)
    assert code == 2 and data["focus_check"]["verdict"] == "inconclusive"
    assert data["focus_check"]["expires_at"] is None
    if problem == "unmapped":
        assert data["focus_check"]["matches"]["T9999"] == []
    elif problem == "future":
        assert data["focus_check"]["uncertain_runs"] == [bad.name]
    else:
        assert data["invalid"] == [bad.name]


@pytest.mark.parametrize(
    "options", [(), ("--focus", "T999"), ("--focus", "TA0009", "--write-suite", "out.yaml")]
)
def test_decision_requires_a_read_only_focus(tmp_path, monkeypatch, capsys, options):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    monkeypatch.chdir(evidence)
    code, data = run(evidence, monkeypatch, capsys, CHECK, *options)
    assert code == 2 and data["verdict"] == "inconclusive" and not list(evidence.iterdir())


def test_ordinary_focus_is_still_advisory(tmp_path, monkeypatch, capsys):
    code, data = run(tmp_path, monkeypatch, capsys, "--focus", "TA0009")
    assert code == 0 and "focus_check" not in data and data["schema"] == "replicant-attack-gaps-1"
