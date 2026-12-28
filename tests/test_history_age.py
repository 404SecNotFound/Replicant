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
"""Keep the two history observations independent of synthetic event time."""

import json
import sys

import pytest

from tests.test_history_impact import trials as trials
from tools import history_impact
from tools import specificity as sp
from tools.coverage_snapshot import DAY

NOW = 1800000000


@pytest.fixture
def review(trials, monkeypatch, capsys):
    def invoke(*options, kind="reference", reverse=False):
        files = [trials / side / (kind + ".json") for side in ("standard", "ongoing")]
        if reverse:
            files.reverse()
        monkeypatch.setattr("time.time", lambda: NOW)
        monkeypatch.setattr(sys, "argv", ["history", *map(str, files), *map(str, options)])
        code = history_impact.main()
        output = capsys.readouterr()
        assert not output.err
        assert not any(
            s in output.out for s in ("private-", "trial-primary", "10.20.", str(trials))
        )
        report = json.loads(output.out)
        assert report["detection"] == "not_run"
        return code, report

    return invoke


def dates(first, second):
    return ["--max-days", 1, "--observed-at", first, second]


@pytest.mark.parametrize("side", ["standard", "ongoing"])
@pytest.mark.parametrize("offset", [0, 1])
def test_oldest_observation_can_be_either_history(review, side, offset):
    stamps = dict.fromkeys(("standard", "ongoing"), NOW)
    stamps[side] -= DAY + offset
    code, data = review(*dates(*stamps.values()))
    assert code == (2 if offset else 0)
    assert data["verdict"] == ("inconclusive" if offset else "pass")
    assert data["measured_verdict"] == "pass"
    age = data["age"]
    assert age["status"] == ("stale" if offset else "current")
    assert age["inputs"][side]["status"] == age["status"]
    assert age["expires_at"] == NOW + 1 - offset and age["expires_first"] == [side]
    assert age["as_of"] == NOW and age["skew_seconds"] == DAY + offset
    assert data["ongoing"]["positive_cases"] == 12


@pytest.mark.parametrize("span,limit,code", [(0, 0, 0), (1, 0, 2), (60, 60, 0), (61, 60, 2)])
def test_current_observations_can_be_too_far_apart(review, span, limit, code):
    status, data = review(*dates(NOW, NOW - span), "--max-skew-seconds", limit)
    assert status == code and data["measured_verdict"] == "pass"
    age = data["age"]
    assert age["status"] == ("skew_exceeded" if code else "current")
    assert age["expires_first"] == (["ongoing"] if span else ["standard", "ongoing"])
    assert age["max_skew_seconds"] == limit
    assert all(i["status"] == "current" for i in age["inputs"].values())


def test_stale_primary_queue_still_exposes_six_losses(review):
    code, data = review(*dates(NOW - DAY - 1, NOW), "--max-skew-seconds", 1, kind="primary")
    assert code == 1 and data["verdict"] == data["measured_verdict"] == "fail"
    assert data["lost"] == 6 and data["age"]["status"] == "stale"


@pytest.mark.parametrize(
    "options",
    [
        ["--observed-at", NOW, NOW],
        ["--max-days", 1],
        ["--max-skew-seconds", 1],
        [*dates(NOW, NOW), "--max-skew-seconds", -1],
        ["--max-days", 0, "--observed-at", NOW, NOW],
        [*dates(NOW, NOW), "--observed-at", NOW, NOW],
        [*dates(NOW, NOW), "--max-days", 2],
        [*dates(NOW, NOW), "--max-skew-seconds", 1, "--max-skew-seconds", 1],
        *[dates(value, NOW) for value in (0, -1, NOW + 1, "private-value", "1_0", "３", "9" * 20)],
        dates(NOW, NOW + 1),
    ],
)
def test_invalid_policy_withholds_results_before_reading(review, monkeypatch, options):
    monkeypatch.setattr(sp, "_read_export", lambda *_: pytest.fail("read export"))
    code, data = review(*options)
    assert code == 2 and data["verdict"] == "inconclusive"
    assert "standard" not in data and "age" not in data


def test_unverified_history_withholds_deadlines(review):
    code, data = review(*dates(NOW, NOW), reverse=True)
    assert code == 2 and "age" not in data and "measured_verdict" not in data


def test_undated_output_keeps_its_original_shape(review):
    code, data = review()
    assert code == 0 and "age" not in data and "measured_verdict" not in data
