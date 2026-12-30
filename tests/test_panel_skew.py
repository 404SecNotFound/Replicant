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
"""A fresh sample cannot bring other samples into the same review window."""

import pytest

from tests.test_panel_age import EDGE, NOW, stamp
from tests.test_panel_age import paths as paths
from tests.test_panel_age import run as run
from tools import specificity

LIMIT = "--max-skew-seconds"
AGE = ["--max-days", "1"]


@pytest.mark.parametrize("maximum,code", [(60, 0), (59, 2)])
@pytest.mark.parametrize("index", range(4))
def test_both_sides_of_every_pair_affect_the_span(run, index, maximum, code):
    times = [NOW] * 4
    times[index] -= 60
    status, report = run(
        *AGE, *stamp(1343, *times[2:]), *stamp(1337, *times[:2]), LIMIT, str(maximum)
    )
    inputs = [
        dict(seed=seed, side=side) for seed in (1337, 1343) for side in ("baseline", "candidate")
    ]
    assert status == code and report["measured_verdict"] == "pass"
    assert report["age"]["status"] == ("skew_exceeded" if code else "current")
    assert report["export_skew"] == dict(
        skew_seconds=60,
        max_skew_seconds=maximum,
        within_limit=not code,
        earliest=[inputs[index]],
        latest=[v for i, v in enumerate(inputs) if i != index],
    )
    for i, row in enumerate(report["samples"]):
        assert row["skew_seconds"] == (60 if i == index // 2 else 0)
        assert row["verdict"] == ("inconclusive" if code and i == index // 2 else "pass")
        assert row["measured_verdict"] == "pass"


def test_synchronized_pairs_can_be_too_far_apart(run):
    code, panel = run(*AGE, *stamp(1343, NOW, NOW), *stamp(1337, NOW - 61, NOW - 61), LIMIT, "60")
    assert code == 2 and panel["export_skew"]["skew_seconds"] == 61
    assert [r["verdict"] for r in panel["samples"]] == ["pass", "pass"]
    assert panel["totals"]["positive_cases"] == 24
    assert panel["age"]["expires_at"] == NOW - 61 + 86401


def test_zero_allows_all_ties_and_retains_staleness(run):
    for when, code in [(EDGE, 0), (EDGE - 1, 2)]:
        status, panel = run(*AGE, *stamp(1337, when, when), *stamp(1343, when, when), LIMIT, "0")
        span = panel["export_skew"]
        assert status == code and span["within_limit"]
        assert len(span["earliest"]) == 4 and span["earliest"] == span["latest"]


@pytest.mark.parametrize("when,status", [(NOW - 1, "skew_exceeded"), (EDGE - 1, "stale")])
def test_noise_failure_is_never_downgraded(run, when, status):
    code, panel = run(
        *AGE,
        *stamp(1337, NOW, when),
        *stamp(1343, NOW, NOW),
        LIMIT,
        "0",
        "--max-role-alerts",
        "scheduled_service",
        "5",
    )
    assert code == 1 and panel["age"]["status"] == status
    assert not panel["export_skew"]["within_limit"]
    assert panel["samples"][0]["failed"] == ["role:scheduled_service"]
    assert panel["samples"][0]["verdict"] == panel["verdict"] == "fail"


@pytest.mark.parametrize(
    "flags",
    [
        [LIMIT, "5"],
        AGE + [LIMIT, "0"],
        AGE + stamp() + [LIMIT, "2"],
        AGE + stamp() + stamp(1343) + [LIMIT, "-1"],
        AGE + stamp() + stamp(1343) + [LIMIT, "1", LIMIT, "9"],
        AGE + stamp() + stamp(1343, NOW + 1, NOW) + [LIMIT, "5"],
    ],
)
def test_invalid_limits_and_incomplete_dates_never_read_samples(run, flags, monkeypatch):
    monkeypatch.setattr(specificity, "_read_export", lambda *_: pytest.fail("opened file"))
    code, panel = run(*flags)
    assert code == 2 and "totals" not in panel and "export_skew" not in panel


def test_existing_freshness_review_keeps_its_shape(run):
    code, panel = run(*AGE, *stamp(), *stamp(1343))
    assert code == 0 and "export_skew" not in panel
    assert all("skew_seconds" not in row for row in panel["samples"])
