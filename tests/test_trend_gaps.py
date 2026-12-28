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
"""Check recurring gaps in dated REP-001 rule observations."""

import pytest

from tests.test_quality_trends import history as history
from tests.test_quality_trends import run
from tools.quality_trends import trends

LIFE = 86401
TOTAL = "--max-total-gap-seconds"
COUNT = "--max-gap-count"


@pytest.mark.parametrize(
    "total,count,code",
    [(8, 2, 0), (7, 2, 1), (8, 1, 1), (0, 0, 1)],
)
def test_late_retests_accumulate_without_counting_replacement_at_expiry(
    history, monkeypatch, capsys, total, count, code
):
    times = [1, 1 + LIFE, 1 + 2 * LIFE + 3, 1 + 3 * LIFE + 8]
    monkeypatch.setattr("time.time", lambda: times[-1])
    status, report = run(
        monkeypatch,
        capsys,
        *(history / (name + ".json") for name in ("reference", "missed", "noisy", "unchanged")),
        times=times,
        options=["--max-days", "1", "--max-gap-seconds", "5", TOTAL, str(total), COUNT, str(count)],
    )
    assert status == code and report["freshness"] == "current"
    assert report["verdict"] == ("gap_exceeded" if code else "no_regression")
    assert report["gap_check"] == dict(maximum=5, observed=5, passed=True)
    assert report["total_gap_check"] == dict(maximum=total, observed=8, passed=total >= 8)
    assert report["gap_count_check"] == dict(maximum=count, observed=2, passed=count >= 2)


@pytest.mark.parametrize("elapsed", [-1, 0, 1, 10])
def test_open_gap_counts_only_elapsed_time_and_keeps_stale_verdict(history, elapsed):
    points = [["100", str(history / "reference.json")], ["200", str(history / "unchanged.json")]]
    result = trends(
        1337, points, 200 + LIFE + elapsed, max_days=1, max_gap_count=0, max_total_gap_seconds=0
    )
    assert result["gap_count_check"] == dict(
        maximum=0, observed=int(elapsed > 0), passed=elapsed <= 0
    )
    assert result["total_gap_check"] == dict(
        maximum=0, observed=max(0, elapsed), passed=elapsed <= 0
    )
    assert "gap_check" not in result
    assert result["verdict"] == ("inconclusive" if elapsed >= 0 else "no_regression")


@pytest.mark.parametrize(
    "name,verdict", [("missed", "regression"), ("unchanged", "limits_exceeded")]
)
def test_alert_findings_remain_visible_alongside_multiple_limits(history, name, verdict):
    points = [["1", str(history / "reference.json")], ["90000", str(history / (name + ".json"))]]
    report = trends(
        1337,
        points,
        90001,
        max_days=1,
        max_gap_count=0,
        max_total_gap_seconds=0,
        max_false_alerts=5,
    )
    assert report["verdict"] == verdict
    assert not report["gap_count_check"]["passed"] and not report["total_gap_check"]["passed"]


@pytest.mark.parametrize("flag", [TOTAL, COUNT])
@pytest.mark.parametrize("mode", ["no_age", "negative", "repeat", "incomplete"])
def test_invalid_gap_review_withholds_metrics(history, monkeypatch, capsys, flag, mode):
    flags = [] if mode == "no_age" else ["--max-days", "1"]
    flags.extend([flag, "-1" if mode == "negative" else "0"])
    if mode == "repeat":
        flags.extend([flag, "1"])
    candidate = "incomplete" if mode == "incomplete" else "unchanged"
    code, data = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / (candidate + ".json"),
        options=flags,
    )
    assert code == 2 and "points" not in data and "freshness_gaps" not in data


@pytest.mark.parametrize("option", ["max_gap_count", "max_total_gap_seconds"])
def test_non_integer_limits_are_rejected_by_api(history, option):
    points = [["100", str(history / "reference.json")], ["200", str(history / "unchanged.json")]]
    result = trends(1337, points, 200, max_days=1, **{option: True})
    assert result["verdict"] == "inconclusive" and "points" not in result
