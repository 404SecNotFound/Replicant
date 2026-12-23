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
"""Exercise readiness and expiration using local evidence and synthetic pilot fixtures."""

import json
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from tests.test_attack_gaps import CATALOG, generate
from tests.test_rep001_pilot import NOW, independent_scope, make_pair
from tools.coverage_snapshot import snapshot


def check(root, monkeypatch, capsys, *args, code=1, now=None):
    from tools.scorecard import main

    with monkeypatch.context() as context:
        if now is not None:
            context.setattr(time, "time", lambda: now)
        context.setattr(sys, "argv", ["scorecard", str(root), *args])
        capsys.readouterr()
        assert main() == code
        output = capsys.readouterr()
        assert not output.err
        assert not any(s in output.out for s in ("private-value", "fixture rule", str(root)))
        return json.loads(output.out)


def ended(pack):
    return int(
        datetime.fromisoformat(
            json.loads((pack / "manifest.json").read_bytes())["ended_at"]
        ).timestamp()
    )


def test_no_evidence_and_no_synthetic_detection_credit(tmp_path, monkeypatch, capsys):
    empty = check(tmp_path, monkeypatch, capsys)
    assert empty["totals"] == {"missing_plan": len(CATALOG.techniques)}
    assert empty["next_expiry"] is None
    assert empty["pilot"] == {"parsed": "not_run", "alerted": "not_run"}
    generate(tmp_path)
    data = check(tmp_path, monkeypatch, capsys, "--technique", "REP-011")
    (row,) = data["entries"]
    assert row["status"] == "missing_receipt" and row["receipt"]["status"] == "not_run"
    assert row["transferability"] == "parser-only" and row["limitation"]
    assert data["local_detection"] == "not_run"


def test_real_tcp_age_boundary_and_advance_warning(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path, transport="tcp")
    end = ended(pack)
    args = ["--technique", "REP-011", "--max-days", "2"]
    for age, warning, expected in [
        (0, 1, "current"),
        (86400, 1, "current"),
        (86401, 1, "expiring"),
        (172800, 0, "current"),
        (172801, 0, "stale"),
        (-1, 0, "stale"),
    ]:
        data = check(
            tmp_path,
            monkeypatch,
            capsys,
            *args,
            "--warn-days",
            str(warning),
            code=0 if expected == "current" else 1,
            now=end + age,
        )
        assert data["totals"] == {expected: 1}
        (row,) = data["entries"]
        for key in ["plan", "receipt"]:
            assert row[key]["run"] == pack.name
            if expected != "stale":
                assert row[key]["expires_at"] == data["next_expiry"] == end + 172801
            else:
                assert data["next_expiry"] is None and "age" in row[key]["reasons"]
        assert data["pilot"]["alerted"] == data["local_detection"] == "not_run"


def test_receipt_failure_survives_plan_and_preset_changes(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path, transport="tcp", drop=True)
    generate(tmp_path)
    generate(tmp_path, seed=99)
    generate(tmp_path, transport="udp")
    generate(tmp_path, param_overrides={"logins": 2})
    data = check(tmp_path, monkeypatch, capsys, "--technique", "REP-011")
    assert data["totals"] == {"failed": 1}
    assert data["entries"][0]["receipt"]["run"] == pack.name
    assert data["entries"][0]["receipt"]["status"] == "fail_no_events"
    assert data["outside_scope"] == 3


def test_drift_and_invalid_input_block_a_green_result(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path, transport="tcp")
    args = ["--technique", "REP-011"]
    (pack / "REPORT.md").write_text("private-value")
    data = check(tmp_path, monkeypatch, capsys, *args)
    assert data["entries"][0]["receipt"]["reasons"] == ["artifacts"]
    bad = generate(tmp_path)
    (bad / "result.json").write_text('{"private-value":true,"private-value":false}')
    data = check(tmp_path, monkeypatch, capsys, *args, code=2)
    assert data["invalid"] == [bad.name] and data["verdict"] == "inconclusive"


def test_newer_stale_run_and_tied_failure_cannot_hide_behind_a_pass():
    from tools.scorecard import latest

    good = dict(ended=100, run="b", stale=[], generated="pass")
    stale = dict(good, ended=101, run="c", stale=["components"])
    failed = dict(good, run="a", generated="fail_contract")
    assert latest([good, failed], "generated")["run"] == "a"
    assert latest([good, stale], "generated")["status"] == "stale"
    assert latest([good, dict(stale, ended=99)], "generated")["run"] == "b"


@pytest.mark.parametrize(
    "args",
    [
        ["--technique", "REP-999"],
        ["--seed", "-1"],
        ["--warn-days", "-1"],
        ["--max-days", "0"],
        ["--pilot", "private-value"],
        ["--current-scope", "private-value"],
    ],
)
def test_invalid_scope_never_passes(tmp_path, monkeypatch, capsys, args):
    data = check(tmp_path, monkeypatch, capsys, *args, code=2)
    assert data["verdict"] == "inconclusive" and "entries" not in data


def test_private_pilot_cannot_supply_missing_local_checks_or_refresh_its_age(
    tmp_path, monkeypatch, capsys
):
    root = tmp_path / "empty"
    root.mkdir()
    pair = make_pair(tmp_path)
    start = NOW - 4000
    baseline = snapshot(root, "fortigate", start - 1, 1)
    (pair / "baseline.json").write_text(json.dumps(baseline))
    args = [
        "--pilot",
        str(pair),
        "--current-scope",
        str(independent_scope(pair)),
        "--max-days",
        "1",
    ]
    last = start + 900 + 86400
    data = check(root, monkeypatch, capsys, *args, "--technique", "REP-001", now=last)
    assert data["totals"] == {"missing_plan": 1}
    assert data["pilot"]["alerted"] == data["pilot"]["parsed"] == "pass"
    assert data["pilot"]["expires_at"] == data["next_expiry"] == last + 1
    assert data["local_detection"] == "not_run"
    stale = check(root, monkeypatch, capsys, *args, now=last + 1)
    assert stale["pilot"]["alerted"] == "stale" and stale["next_expiry"] is None
    assert stale["pilot"]["reason"] == "age"
    check(root, monkeypatch, capsys, *args, "--technique", "REP-011", now=last, code=2)
    check(root, monkeypatch, capsys, *args, "--vendor", "checkpoint", now=last, code=2)
    (pair / "scope.json").write_text('{"owner":"private-value"}')
    check(root, monkeypatch, capsys, *args, now=last, code=2)


def test_schedule_and_dispatch_retain_all_profile_scorecards():
    path = Path(__file__).parents[1] / ".github/workflows/offline-regression.yml"
    steps = yaml.load(path.read_text(), Loader=yaml.BaseLoader)["jobs"]["regression"]["steps"]
    receipt = next(s for s in steps if "--catalog-receipts" in s.get("run", ""))
    score = next(s for s in steps if "tools.scorecard" in s.get("run", ""))
    assert steps.index(receipt) < steps.index(score) < len(steps) - 1
    assert score["if"] == receipt["if"]
    assert "fortigate paloalto checkpoint" in score["run"]
    assert 'tools.scorecard out/receipts/evidence --vendor "$vendor"' in score["run"]
    assert "out/scorecards/$vendor.json" in score["run"] and "--pilot" not in score["run"]
    assert "continue-on-error" not in score


def test_requested_pilot_failure_blocks_otherwise_current_scorecard(tmp_path, monkeypatch, capsys):
    root = tmp_path / "local"
    root.mkdir()
    end = ended(generate(root, "REP-001", transport="tcp"))
    monkeypatch.setattr("tests.test_rep001_pilot.NOW", end)
    pair = make_pair(tmp_path)
    empty = tmp_path / "baseline"
    empty.mkdir()
    (pair / "baseline.json").write_text(json.dumps(snapshot(empty, "fortigate", end - 4001, 30)))
    args = [
        "--technique",
        "REP-001",
        "--pilot",
        str(pair),
        "--current-scope",
        str(independent_scope(pair)),
    ]
    good = check(root, monkeypatch, capsys, *args, code=0, now=end)
    assert good["next_expiry"] == end - 3100 + 30 * 86400 + 1
    export = pair / "positive.json"
    original = json.loads(export.read_text())
    export.write_text(json.dumps(dict(original, alerts=[])))
    failed = check(root, monkeypatch, capsys, *args, now=end)
    assert failed["totals"] == {"current": 1}
    assert failed["pilot"]["parsed"] == "pass" and failed["pilot"]["alerted"] == "fail"
    assert failed["verdict"] == "action_required"


def test_export_missing_steps_preserves_scope_and_runs_locally(tmp_path, monkeypatch, capsys):
    from tools.regression import Suite, run

    root = tmp_path / "input"
    generate(root, seed=42)
    originals = set(root.iterdir())
    path = tmp_path / "private-value.yaml"
    args = [
        "--technique",
        "REP-011",
        "--technique",
        "REP-018",
        "--seed",
        "42",
        "--transport",
        "udp",
        "--write-suite",
        str(path),
    ]
    data = check(root, monkeypatch, capsys, *args)
    assert data["suite"] == {"status": "written", "cases": 2, "remaining": 0}
    assert set(root.iterdir()) == originals
    assert "RUN-" not in path.read_text()
    raw = yaml.safe_load(path.read_text())
    assert "transport" not in raw["cases"][0]
    suite = Suite.model_validate(raw)
    assert [(c.id, c.tier, c.transport) for c in suite.cases] == [
        ("REP-018-fortigate", "plan", None),
        ("REP-011-fortigate", "ingest", "udp"),
    ]
    assert all(c.seed == 42 and c.intensity == "low" for c in suite.cases)
    output = tmp_path / "checks"
    assert run(suite, output) == 0
    checked = check(output / "evidence", monkeypatch, capsys, *args[:-2])
    assert checked["totals"] == {"missing_receipt": 1, "current": 1}
    assert "suite" not in checked and checked["local_detection"] == "not_run"


def test_export_limits_selected_checks_in_review_order(tmp_path, monkeypatch, capsys):
    path = tmp_path / "next.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        "--vendor",
        "checkpoint",
        "--intensity",
        "medium",
        "--technique",
        "REP-018",
        "--technique",
        "REP-011",
        "--technique",
        "REP-011",
        "--write-suite",
        str(path),
        "--limit",
        "1",
    )
    assert data["suite"] == {"status": "written", "cases": 1, "remaining": 1}
    [case] = yaml.safe_load(path.read_text())["cases"]
    assert case["technique"] == "REP-011" and case["vendor"] == "checkpoint"
    assert case["intensity"] == "medium"


def test_export_only_renews_passing_pairs_in_warning_window(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path, transport="tcp")
    path = tmp_path / "next.yaml"
    args = ["--technique", "REP-011", "--write-suite", str(path), "--warn-days", "1"]
    end = ended(pack)
    for age, status, code in [(0, "current", 0), (31, "stale", 1), (30, "expiring", 1)]:
        data = check(tmp_path, monkeypatch, capsys, *args, now=end + age * 86400, code=code)
        assert data["totals"] == {status: 1}
        if status != "expiring":
            assert data["suite"]["status"] == "empty" and not path.exists()
    [case] = yaml.safe_load(path.read_text())["cases"]
    assert case["tier"] == "ingest" and case["transport"] == "tcp"


def test_export_never_retries_failure_or_history_gap(tmp_path, monkeypatch, capsys):
    path = tmp_path / "next.yaml"
    args = ["--technique", "REP-011", "--write-suite", str(path)]
    generate(tmp_path, transport="tcp", drop=True)
    generate(tmp_path)
    data = check(tmp_path, monkeypatch, capsys, *args)
    assert data["totals"] == {"failed": 1} and data["suite"]["status"] == "empty"
    other = tmp_path / "recovered"
    pack = generate(other, transport="tcp")
    data = check(
        other,
        monkeypatch,
        capsys,
        *args,
        "--history-days",
        "1",
        "--max-gap-seconds",
        "0",
        now=ended(pack) + 2,
    )
    assert data["current_verdict"] == "current" and data["suite"]["status"] == "empty"
    assert not path.exists()


@pytest.mark.parametrize("invalid", ["bad_pack", "future_history"])
def test_export_withheld_on_inconclusive_review(tmp_path, monkeypatch, capsys, invalid):
    pack = generate(tmp_path)
    now = ended(pack)
    if invalid == "bad_pack":
        (pack / "result.json").write_text("{}")
    else:
        now -= 1
    path = tmp_path / "next.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        "--write-suite",
        str(path),
        "--history-days",
        "1",
        code=2,
        now=now,
    )
    assert data["suite"] == {"status": "withheld", "cases": 0} and not path.exists()


@pytest.mark.parametrize(
    "kind", ["existing", "linked_pack", "repeat", "limit", "zero", "large", "no_suite"]
)
def test_export_rejects_ambiguous_or_unsafe_output(tmp_path, monkeypatch, capsys, kind):
    path = tmp_path / "private-value.yaml"
    if kind == "existing":
        path.write_text("original")
    if kind == "linked_pack":
        (tmp_path / "link").symlink_to(generate(tmp_path), target_is_directory=True)
        path = tmp_path / "link" / "next.yaml"
    options = ["--write-suite", str(path)]
    if kind == "repeat":
        options += ["--write-suite", str(tmp_path / "other.yaml")]
    if kind == "limit":
        options += ["--limit", "2", "--limit", "1"]
    if kind in ("zero", "large"):
        options += ["--limit", "0" if kind == "zero" else "501"]
    if kind == "no_suite":
        options = ["--limit", "1"]
    data = check(tmp_path, monkeypatch, capsys, *options, code=2)
    assert data["verdict"] == "inconclusive" and not (tmp_path / "other.yaml").exists()
    if kind == "existing":
        assert path.read_text() == "original"
    else:
        assert not path.exists()
