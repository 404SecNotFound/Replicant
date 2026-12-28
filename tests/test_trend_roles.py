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
"""Check each benign role's absolute limit across complete REP-001 histories."""

import json

import pytest

from tests.test_quality_trends import history as history
from tests.test_quality_trends import run
from tools import specificity as sp

ROLE = "--max-role-alerts"
SERVICE = "role:scheduled_service"
BOUNDARY = "role:below_minimum"


@pytest.fixture
def series(history, monkeypatch, capsys):
    def check(*args, names=("reference", "unchanged")):
        paths = [history / (name + ".json") if isinstance(name, str) else name for name in names]
        return run(monkeypatch, capsys, *paths, options=args)

    return check


@pytest.mark.parametrize("maximum,code", [(6, 0), (5, 1)])
def test_persistent_noise_even_when_total_passes(series, maximum, code):
    status, data = series(
        "--max-false-alerts", "6", ROLE, "scheduled_service", str(maximum), ROLE, "workstation", "0"
    )
    assert status == code and data["schema"] == "replicant-trends-7"
    assert data["trend_verdict"] == "no_regression"
    assert data["verdict"] == ("limits_exceeded" if code else "no_regression")
    assert data["role_limits"] == dict(scheduled_service=maximum, workstation=0)
    assert data["limits"] == dict(max_false_alerts=6)
    for n, point in enumerate(data["points"], 1):
        checks = point["checks"]
        assert checks["false_alerts"]["passed"] and checks["role:workstation"]["passed"]
        assert checks[SERVICE] == dict(
            maximum=maximum,
            observed=6,
            passed=not code,
            consecutive_failures=n if code else 0,
            failing_since=1700000000 if code else None,
        )


def test_roles_reset_independently_and_keep_the_first_failure(series, history, tmp_path):
    noisy = history / "noisy.json"
    repeat = tmp_path / "again.json"
    repeat.write_text(json.dumps(dict(json.loads(noisy.read_bytes()), rule_revision="again")))
    code, data = series(
        ROLE,
        "scheduled_service",
        "5",
        ROLE,
        "below_minimum",
        "0",
        names=(noisy, "reference", repeat, "unchanged"),
    )
    assert (
        code == 1 and data["limits_verdict"] == "fail" and data["trend_verdict"] == "no_regression"
    )
    assert [p["checks"][SERVICE]["consecutive_failures"] for p in data["points"]] == [1, 2, 3, 4]
    checks = [p["checks"][BOUNDARY] for p in data["points"]]
    assert [c["consecutive_failures"] for c in checks] == [1, 0, 1, 0]
    assert [c["failing_since"] for c in checks] == [1700000000, None, 1700000002, None]


def test_role_only_policy_can_recover(series):
    code, data = series(ROLE, "below_minimum", "0", names=("noisy", "reference"))
    assert code == 0 and data["limits_verdict"] == "pass" and data["limits"] == {}
    assert data["points"][0]["checks"][BOUNDARY]["observed"] == 6
    assert data["points"][1]["checks"][BOUNDARY]["observed"] == 0


def test_regression_and_expiry_retain_the_latest_absolute_failure(series, monkeypatch):
    opts = [
        ROLE,
        "below_minimum",
        "0",
        "--max-days",
        "1",
        "--max-gap-seconds",
        "0",
        "--max-delay-increase",
        "0",
        "--max-delay-seconds",
        "1369",
    ]
    for age, expected in ((86400, 1), (86401, 2)):
        monkeypatch.setattr("time.time", lambda age=age: 1700000001 + age)
        code, data = series(*opts, names=("reference", "noisy"))
        assert code == expected and data["schema"] == "replicant-trends-7"
        assert data["verdict"] == ("regression" if code == 1 else "inconclusive")
        assert data["trend_verdict"] == "regression" and data["limits_verdict"] == "fail"
        assert data["points"][-1]["checks"][BOUNDARY]["failing_since"] == 1700000001


@pytest.mark.parametrize(
    "options",
    [
        ["minimum", "1"],
        ["callback", "1"],
        ["private-value", "0"],
        ["", "1"],
        ["scheduled_service", "1", ROLE, "scheduled_service", "2"],
        *[["workstation", raw] for raw in ("-1", "1.0", "1_0", "３", "")],
    ],
)
def test_invalid_role_policies_withhold_all_points(series, monkeypatch, options):
    monkeypatch.setattr(sp, "_read_export", lambda *_: pytest.fail("opened file"))
    code, data = series(ROLE, *options)
    assert code == 2 and "points" not in data and "role_limits" not in data


def test_incomplete_middle_point_withholds_policy_results(series):
    code, data = series(ROLE, "below_minimum", "0", names=("noisy", "incomplete", "unchanged"))
    assert code == 2 and data["point"] == 2
    assert "points" not in data and "limits_verdict" not in data


def test_no_policy_leaves_old_schema(series):
    code, data = series()
    assert code == 0 and data["schema"] == "replicant-trends-1"
    assert "role_limits" not in data and "checks" not in data["points"][0]
