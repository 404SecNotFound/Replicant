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
"""Verify observation deadlines across all nine inputs independently of synthetic delay."""

import pytest

from replicant.config.settings import VENDORS
from tests.test_scenario_matrix import examples as examples
from tests.test_scenario_matrix import run as run
from tools import scenario_check
from tools.coverage_snapshot import DAY

NOW = 1800000000


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setattr("time.time", lambda: NOW)


def dates(**changes):
    return [
        str(value)
        for v in reversed(VENDORS)
        for value in ("--observed-at", v, *changes.get(v, [NOW] * 3))
    ]


@pytest.mark.parametrize("scenario", ["SCEN-004", "SCEN-005"])
@pytest.mark.parametrize("late", [0, 1])
def test_all_oldest_inputs_and_first_stale_second(run, scenario, late):
    oldest = NOW - DAY - late
    code, data = run(
        "--max-days",
        "1",
        *dates(checkpoint=[oldest, NOW, oldest], fortigate=[oldest, oldest, NOW]),
        scenario=scenario,
    )
    assert code == (2 if late else 0)
    assert data["verdict"] == ("inconclusive" if late else "pass")
    assert data["measured_verdict"] == "pass" and data["clean_profiles"] == 3
    assert data["stale_profiles"] == (["fortigate", "checkpoint"] if late else [])
    age = data["age"]
    assert age["status"] == ("stale" if late else "current")
    assert age["expires_at"] == oldest + DAY + 1
    assert age["expires_first"] == {
        "fortigate": ["parsed", "baseline"],
        "checkpoint": ["parsed", "candidate"],
    }
    assert age["as_of"] == NOW and age["skew_seconds"] == DAY + late
    row = data["profiles"]["checkpoint"]
    assert row["measured_verdict"] == "no_regression"
    assert row["verdict"] == ("inconclusive" if late else "no_regression")
    assert row["age"]["inputs"]["baseline"]["status"] == "current"
    assert row["age"]["inputs"]["candidate"]["status"] == age["status"]
    assert data["profiles"]["paloalto"]["verdict"] == "no_regression"


@pytest.mark.parametrize("limit", [59, 60])
def test_skew_includes_latest_rule_even_with_fresh_inputs(run, limit):
    stamps = dict.fromkeys(VENDORS, [NOW - 60] * 3)
    stamps["checkpoint"] = [NOW - 60, NOW, NOW - 55]
    code, data = run("--max-days", "1", "--max-skew-seconds", str(limit), *dates(**stamps))
    assert code == (2 if limit < 60 else 0)
    assert data["age"]["status"] == ("skew_exceeded" if limit < 60 else "current")
    assert data["age"]["skew_seconds"] == 60 and data["stale_profiles"] == []
    assert data["measured_verdict"] == "pass"


def test_regression_survives_expiry_and_skew(run):
    code, data = run(
        "--max-days",
        "1",
        "--max-skew-seconds",
        "0",
        "--max-delay-seconds",
        "811",
        *dates(paloalto=[NOW - DAY - 1, NOW, NOW]),
    )
    assert code == 1 and data["measured_verdict"] == data["verdict"] == "fail"
    assert data["age"]["status"] == "stale"
    assert data["profiles"]["paloalto"]["verdict"] == "regression"
    assert data["failed_profiles"] == list(VENDORS)


@pytest.mark.parametrize(
    "flags",
    [
        dates(),
        ["--max-days", "1"],
        ["--max-skew-seconds", "0"],
        ["--max-days", "0", *dates()],
        ["--max-days", "1", "--max-days", "2", *dates()],
        ["--max-days", "1", "--max-skew-seconds", "-1", *dates()],
        ["--max-days", "1", *dates()[:-5]],
        ["--max-days", "1", *dates(), *dates()[:5]],
        ["--max-days", "1", "--observed-at", "private", "1", "2", "3", *dates()[5:]],
        *[
            ["--max-days", "1", *dates(fortigate=stamps)]
            for stamps in (
                [0, 1, 1],
                [NOW, NOW - 1, NOW],
                [NOW, NOW, NOW - 1],
                [1, NOW + 1, NOW],
                [1, NOW, NOW + 1],
                ["private", 1, 2],
                ["１", 1, 2],
                ["1_0", 10, 10],
                ["9" * 20, 1, 2],
            )
        ],
    ],
)
def test_reject_unusable_clocks_before_opening_exports(run, monkeypatch, flags):
    monkeypatch.setattr(scenario_check, "check", lambda *_: pytest.fail("opened profile"))
    code, data = run(*flags)
    assert code == 2 and "age" not in data and "profiles" not in data


def test_bad_parse_withholds_age_and_scores(run):
    def edit(root, files):
        files[0] = root.parent / "fortigate" / "local.json"

    code, data = run("--max-days", "1", *dates(), edit=edit)
    assert code == 2 and "age" not in data and "profiles" not in data


def test_undated_output_is_unchanged(run):
    code, data = run()
    assert code == 0 and "age" not in data and "measured_verdict" not in data
    assert all("age" not in row for row in data["profiles"].values())
