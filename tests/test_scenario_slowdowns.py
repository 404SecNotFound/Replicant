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
"""Catch delayed full-chain alerts even when the absolute target is met."""

import json

import pytest

from tests.test_scenario_alerts import run as single
from tests.test_scenario_matrix import examples as examples
from tests.test_scenario_matrix import run as run
from tests.test_scenario_matrix import update
from tools import scenario_alerts

LIMIT = "--max-delay-increase"


def earlier(root, files, folder, seconds=5):
    # Use the earliest admissible supporting records so the earlier alert
    # never cites a future event. Change only the baseline observation.
    plan = scenario_alerts._plan(root.parent.name, 1337)
    groups, _ = scenario_alerts._streams(plan)
    lines = [g[0] for g in groups]
    if plan.scenario_id == "SCEN-005":
        lines[1:2] = groups[1]
    when = json.loads(files[1].read_bytes())["observed_through"] - seconds
    assert when >= scenario_alerts._ready_at(plan)
    alert = dict(alert_id="private", fired_at=when, lines=lines)
    files[1] = update(files[1], dict(alerts=[alert]), folder)


@pytest.fixture
def review(examples, tmp_path, monkeypatch, capsys):
    def invoke(*flags, scenario="SCEN-005", code=0, edit=None):
        root = examples / scenario / "fortigate"
        files = [root / name for name in ("local.json", "baseline.json", "unchanged.json")]
        if edit:
            edit(root, files, tmp_path)
        return single(
            monkeypatch,
            capsys,
            scenario,
            "--parsed",
            files[0],
            "--compare",
            *files[1:],
            *flags,
            code=code,
        )

    return invoke


@pytest.mark.parametrize("scenario", ["SCEN-004", "SCEN-005"])
@pytest.mark.parametrize("maximum,code", [(4, 1), (5, 0)])
def test_limit_is_inclusive_and_uses_elapsed_time(review, scenario, maximum, code):
    data = review(LIMIT, maximum, scenario=scenario, code=code, edit=earlier)
    assert data["delay_delta_seconds"] == 5
    assert data["delay_increase_check"] == dict(maximum=maximum, observed=5, passed=not code)
    assert data["regressions"] == (["max_delay_increase"] if code else [])


def test_faster_first_chain_and_out_of_order_repeats(review):
    def edit(root, files, folder):
        earlier(root, files, folder)
        a = json.loads(files[1].read_bytes())["alerts"][0]
        b = json.loads(files[2].read_bytes())["alerts"][0]
        for index, seconds in ((1, 0), (2, -1)):
            first = dict(a, fired_at=a["fired_at"] + seconds)
            files[index] = update(
                root / ("baseline.json" if index == 1 else "unchanged.json"),
                dict(alerts=[b, first]),
                folder,
            )

    data = review(LIMIT, 0, edit=edit)
    assert data["delay_delta_seconds"] == -1
    assert data["delay_increase_check"] == dict(maximum=0, observed=0, passed=True)


@pytest.mark.parametrize("old,new,code", [(False, True, 2), (False, False, 2), (True, False, 1)])
def test_missing_comparison_never_becomes_zero(review, old, new, code):
    def edit(root, files, folder):
        for i, detected in enumerate((old, new), 1):
            if not detected:
                files[i] = update(files[i], dict(alerts=[]), folder)

    data = review(LIMIT, 0, code=code, edit=edit)
    assert data["delay_increase_check"] == dict(maximum=0, observed=None, passed=None)
    assert data["regressions"] == (["missed"] if code == 1 else [])


def test_absolute_limit_and_expired_input_cannot_hide_slowdown(review):
    data = review(
        LIMIT,
        4,
        "--max-delay-seconds",
        811,
        "--max-days",
        1,
        "--observed-at",
        1,
        2,
        3,
        edit=earlier,
        code=1,
    )
    assert data["age"]["status"] == "stale" and data["measured_verdict"] == "regression"
    assert set(data["regressions"]) == {"max_delay_increase", "max_delay_seconds"}


@pytest.mark.parametrize("scenario", ["SCEN-004", "SCEN-005"])
def test_matrix_only_blocks_the_slower_profile(run, tmp_path, scenario):
    def edit(root, files):
        earlier(root, files, tmp_path)

    code, data = run(LIMIT, "4", scenario=scenario, edit=edit)
    assert code == 1 and data["failed_profiles"] == ["paloalto"] and data["clean_profiles"] == 3
    assert data["profiles"]["paloalto"]["regressions"] == ["max_delay_increase"]
    for vendor, row in data["profiles"].items():
        assert row["delay_increase_check"]["passed"] == (vendor != "paloalto")


@pytest.mark.parametrize("absolute,expected", [("812", 2), ("811", 1)])
def test_matrix_with_a_recovered_miss_preserves_other_failures(run, tmp_path, absolute, expected):
    def edit(root, files):
        files[1] = update(files[1], dict(alerts=[]), tmp_path)

    code, data = run(LIMIT, "1", "--max-delay-seconds", absolute, edit=edit)
    assert code == expected and data["unmeasured_delay_profiles"] == ["paloalto"]
    assert data["profiles"]["paloalto"]["delay_increase_check"]["passed"] is None
    if code == 2:
        assert (
            data["failed_profiles"] == []
            and data["profiles"]["paloalto"]["verdict"] == "inconclusive"
        )
    else:
        assert len(data["failed_profiles"]) == 3


@pytest.mark.parametrize("flags", [(LIMIT, "-1"), (LIMIT, "1", LIMIT, "2")])
def test_invalid_limit_withholds_both_reports(review, run, flags):
    assert "candidate" not in review(*flags, code=2)
    code, data = run(*flags)
    assert code == 2 and "profiles" not in data


def test_exercise_cannot_take_a_comparison_limit(tmp_path, monkeypatch, capsys):
    out = tmp_path / "new"
    single(monkeypatch, capsys, "SCEN-004", "--exercise", out, LIMIT, 0, code=2)
    assert not out.exists()


def test_default_still_reports_ungraded_delay(review, run):
    data = review(edit=earlier)
    assert data["delay_delta_seconds"] == 5 and "delay_increase_check" not in data
    assert "unmeasured_delay_profiles" not in run()[1]
