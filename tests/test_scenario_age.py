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
"""Date each input to scenario alert comparisons on the observation clock."""

import time

import pytest

from tests.test_scenario_alerts import run
from tools import scenario_alerts as alerts
from tools import scenario_check

NOW = 1800000000
EDGE = NOW - 86400


@pytest.fixture(scope="module")
def folder(tmp_path_factory):
    root = tmp_path_factory.mktemp("private") / "scenario"
    info = scenario_check.check("fortigate", 1337, root, None, "SCEN-005")
    result = alerts._exercise(root, alerts._plan("SCEN-005", 1337), info["export_sha256"])
    assert result["verdict"] == "pass"
    return root


@pytest.fixture
def check(monkeypatch, capsys, folder):
    monkeypatch.setattr(time, "time", lambda: NOW)

    def invoke(*flags, candidate="unchanged", parsed=True, code=2):
        inputs = ["--parsed", folder / "local.json"] if parsed else []
        return run(
            monkeypatch,
            capsys,
            "SCEN-005",
            *inputs,
            "--compare",
            folder / "baseline.json",
            folder / (candidate + ".json"),
            *flags,
            code=code,
        )

    return invoke


def test_every_input_current_through_last_second_and_original_mode_is_undated(check):
    original = check(code=0)
    assert "age" not in original and "measured_verdict" not in original
    data = check("--max-days", 1, "--observed-at", EDGE, NOW, EDGE + 20, code=0)
    assert data["verdict"] == data["measured_verdict"] == "no_regression"
    assert data["age"]["expires_at"] == NOW + 1
    assert data["age"]["status"] == "current" and data["age"]["as_of"] == NOW
    assert data["age"]["inputs"]["candidate"]["observed_at"] == EDGE + 20
    assert (
        data["candidate"] == original["candidate"]
        and data["observed_through"] == original["observed_through"]
    )


def test_a_fresh_alert_comparison_does_not_renew_an_old_parser_observation(check):
    data = check("--max-days", 1, "--observed-at", EDGE - 1, NOW, NOW, "--require-clean")
    assert data["measured_verdict"] == "no_regression" and data["verdict"] == "inconclusive"
    assert data["candidate"]["clean"] and data["age"]["expires_at"] == NOW
    assert data["age"]["inputs"]["parsed"]["status"] == "stale"
    assert data["age"]["inputs"]["baseline"]["status"] == "current"


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_identify_each_stale_revision_without_assuming_revision_order(check, side):
    pair = [NOW, NOW]
    pair[int(side == "candidate")] = EDGE - 2
    data = check("--max-days", 1, "--observed-at", EDGE - 5, *pair)
    assert data["age"]["inputs"][side]["status"] == "stale"
    assert data["age"]["expires_at"] == NOW - 4


def test_keep_regression_and_delay_failure_when_stale(check):
    data = check(
        "--max-days",
        1,
        "--observed-at",
        EDGE - 1,
        NOW,
        NOW,
        "--max-delay-seconds",
        811,
        candidate="noisy",
        code=1,
    )
    assert data["age"]["status"] == "stale"
    assert data["measured_verdict"] == data["verdict"] == "regression"
    assert {"false_alerts", "max_delay_seconds"} <= set(data["regressions"])


@pytest.mark.parametrize(
    "options",
    [
        ["--max-days", 1],
        ["--observed-at", EDGE, NOW, NOW],
        ["--max-days", 0, "--observed-at", EDGE, NOW, NOW],
        ["--max-days", 1, "--max-days", 2, "--observed-at", EDGE, NOW, NOW],
        ["--max-days", 1, "--observed-at", EDGE, NOW, NOW, "--observed-at", EDGE, NOW, NOW],
        ["--max-days", 1, "--observed-at", 0, NOW, NOW],
        ["--max-days", 1, "--observed-at", EDGE, NOW + 1, NOW],
        ["--max-days", 1, "--observed-at", EDGE, EDGE - 1, NOW],
        ["--max-days", 1, "--observed-at", EDGE, NOW, EDGE - 1],
    ],
)
def test_invalid_policy_stops_before_reading_parser(check, options, monkeypatch):
    monkeypatch.setattr(scenario_check, "check", lambda *_: pytest.fail("read parser export"))
    data = check(*options)
    assert data["verdict"] == "inconclusive" and "candidate" not in data and "age" not in data


def test_requires_explicit_parser_and_complete_inputs(check):
    options = ["--max-days", 1, "--observed-at", EDGE, NOW, NOW]
    for data in [check(*options, parsed=False), check(*options, candidate="incomplete")]:
        assert data["verdict"] == "inconclusive" and "age" not in data and "baseline" not in data


def test_exercise_cannot_claim_current_evidence(tmp_path, monkeypatch, capsys):
    root = tmp_path / "example"
    data = run(
        monkeypatch,
        capsys,
        "SCEN-004",
        "--exercise",
        root,
        "--max-days",
        1,
        "--observed-at",
        EDGE,
        NOW,
        NOW,
        code=2,
    )
    assert not root.exists() and "age" not in data
