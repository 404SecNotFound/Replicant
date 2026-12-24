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
"""Check role-specific budgets independently of aggregate false-alert counts."""

import json
import sys

import pytest

from tools import specificity as sp


@pytest.fixture(scope="module")
def sample():
    data, truth, events = sp._fixture(1337)
    return data, truth, sp.reference(data)


@pytest.fixture
def evaluate(tmp_path, sample, monkeypatch, capsys):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    baseline = tmp_path / "before.json"
    candidate = tmp_path / "after.json"

    def run(mode, *args, changes=None, both=False):
        old = {**export.model_dump(), **(changes if both and changes else {})}
        baseline.write_text(json.dumps(old))
        candidate.write_text(json.dumps({**old, "rule_revision": "2", **(changes or {})}))
        files = [baseline, candidate] if mode == "--compare" else [candidate]
        monkeypatch.setattr(
            sys, "argv", ["specificity", str(tmp_path), mode, *map(str, files), *args]
        )
        code = sp.main()
        return code, json.loads(capsys.readouterr().out)

    return run


@pytest.mark.parametrize("mode", ["--score", "--compare"])
@pytest.mark.parametrize(("maximum", "status"), [("6", 0), ("5", 1)])
def test_unchanged_noise_is_checked_per_role(evaluate, mode, maximum, status):
    code, row = evaluate(
        mode,
        "--max-role-alerts",
        "scheduled_service",
        maximum,
        "--max-role-alerts",
        "workstation",
        "0",
        "--max-false-alerts",
        "6",
    )
    assert code == status
    assert row["candidate_checks"]["false_alerts"]["passed"]
    assert row["role_checks"] == {
        "scheduled_service": dict(maximum=int(maximum), observed=6, passed=status == 0),
        "workstation": dict(maximum=0, observed=0, passed=True),
    }
    if mode == "--compare":
        assert row["changes"] == []
        assert row["verdict"] == ("regression" if status else "no_regression")
    else:
        assert row["verdict"] == ("fail" if status else "pass")


@pytest.mark.parametrize("mode", ["--score", "--compare"])
def test_small_role_excess_cannot_hide_in_total(sample, evaluate, mode):
    _, truth, ref = sample
    service = next(c for c in truth["cases"] if c["role"] == "scheduled_service")
    boundary = next(c for c in truth["cases"] if c["role"] == "below_minimum")
    alerts = [a.model_dump() for a in ref.alerts if a.src != service["src"]]
    alerts.append(
        dict(
            alert_id="extra", fired_at=sp.END - 1, **{k: boundary[k] for k in ("src", "dst", "dpt")}
        )
    )
    code, row = evaluate(
        mode,
        "--max-role-alerts",
        "below_minimum",
        "0",
        "--max-false-alerts",
        "6",
        changes=dict(alerts=alerts),
        both=True,
    )
    assert code == 1 and row["candidate_checks"]["false_alerts"]["passed"]
    assert row["role_checks"]["below_minimum"] == dict(maximum=0, observed=1, passed=False)


def test_count_distinct_repeats_on_the_same_service(sample, evaluate):
    _, truth, ref = sample
    service = next(c["src"] for c in truth["cases"] if c["role"] == "scheduled_service")
    alerts = [a.model_dump() for a in ref.alerts]
    alerts.append(dict(next(a for a in alerts if a["src"] == service), alert_id="another"))
    status, row = evaluate(
        "--score", "--max-role-alerts", "scheduled_service", "6", changes=dict(alerts=alerts)
    )
    assert status == 1 and row["role_checks"]["scheduled_service"]["observed"] == 7


@pytest.mark.parametrize("mode", ["--score", "--compare"])
@pytest.mark.parametrize("change", [dict(events=None), dict(events=[]), dict(complete=False)])
def test_unknown_role_measurements_stay_inconclusive(evaluate, mode, change):
    code, row = evaluate(mode, "--max-role-alerts", "workstation", "0", changes=change)
    assert code == 2 and row["verdict"] == "inconclusive" and "role_checks" not in row


@pytest.mark.parametrize(
    "args",
    [
        ["private-role", "1"],
        ["callback", "1"],
        ["minimum", "1"],
        ["scheduled_service", "-1"],
        ["workstation", "1.5"],
        ["workstation", "1", "--max-role-alerts", "workstation", "2"],
    ],
)
def test_reject_unknown_positive_or_duplicate_roles(evaluate, args):
    code, row = evaluate("--score", "--max-role-alerts", *args)
    assert code == 2 and row["verdict"] == "inconclusive"
    assert "role_checks" not in row and "private-role" not in str(row)


def test_passing_role_limit_preserves_other_failures(evaluate):
    code, row = evaluate(
        "--compare", "--max-role-alerts", "scheduled_service", "6", "--max-false-alerts", "5"
    )
    assert code == 1 and row["role_checks"]["scheduled_service"]["passed"]
    code, row = evaluate(
        "--compare", "--max-role-alerts", "scheduled_service", "0", changes=dict(alerts=[])
    )
    assert code == 1 and row["role_checks"]["scheduled_service"]["passed"]


def test_role_limits_cannot_create_a_benchmark(tmp_path, monkeypatch, capsys):
    path = tmp_path / "new"
    monkeypatch.setattr(
        sys, "argv", ["specificity", str(path), "--max-role-alerts", "workstation", "0"]
    )
    assert sp.main() == 2 and not path.exists()
    assert "--score" in capsys.readouterr().err
