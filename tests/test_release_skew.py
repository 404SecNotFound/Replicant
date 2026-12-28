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
"""A recent measurement cannot bring a separate trial into the same review window."""

import time

import pytest

from tests.test_release_readiness import benchmark as benchmark
from tests.test_release_readiness import clocks, run
from tests.test_release_readiness import packet as packet

LIMIT = "--max-skew-seconds"
NAMES = ["parser_baseline", "parser_candidate", "rules_baseline", "rules_candidate"]


@pytest.fixture
def now(monkeypatch):
    stamp = int(time.time())
    monkeypatch.setattr(time, "time", lambda: stamp)
    return stamp


@pytest.mark.parametrize("maximum,code", [(60, 0), (59, 2)])
@pytest.mark.parametrize("index", range(4))
def test_span_uses_every_export_with_inclusive_boundary(
    packet, now, monkeypatch, capsys, index, maximum, code
):
    ages = [5] * 4
    ages[index] = 65
    status, report = run(
        packet, monkeypatch, capsys, age=None, extra=(*clocks(now, ages), LIMIT, str(maximum))
    )
    assert status == code and report["failed"] == []
    assert report["export_skew"] == dict(
        max_skew_seconds=maximum,
        skew_seconds=60,
        earliest=[NAMES[index]],
        latest=[name for name in NAMES if name != NAMES[index]],
        within_limit=not code,
    )
    assert report["parser"]["matched"] == 486 and report["rules"]["missed_positives"] == 0
    if code:
        assert list(report["untested"]) == ["export_skew"]
        assert report["expires_at"] is None and report["expires_first"] == []
    else:
        assert not report["untested"]
        assert report["expires_at"] == now - 65 + 30 * 86400 + 1


def test_zero_allows_identical_times_and_keeps_all_ties(packet, now, monkeypatch, capsys):
    status, data = run(
        packet, monkeypatch, capsys, age=None, extra=(*clocks(now, [60] * 4), LIMIT, "0")
    )
    assert status == 0
    assert data["export_skew"]["earliest"] == data["export_skew"]["latest"] == NAMES
    assert data["export_skew"]["skew_seconds"] == 0


def test_within_pair_ties_cannot_hide_a_wide_gap_or_measured_failure(
    packet, now, monkeypatch, capsys
):
    code, data = run(
        packet,
        monkeypatch,
        capsys,
        age=None,
        rule="missed",
        extra=(*clocks(now, [0, 0, 61, 61]), LIMIT, "60"),
    )
    assert code == 1 and "rule_regression" in data["failed"]
    assert data["export_skew"]["earliest"] == NAMES[2:]
    assert data["export_skew"]["latest"] == NAMES[:2]
    assert "export_skew" in data["untested"] and data["expires_at"] is None


@pytest.mark.parametrize("fault", ["missing", "future", "zero"])
def test_partial_dates_do_not_support_a_span(packet, now, monkeypatch, capsys, fault):
    stamps = clocks(now, [0, 0, 0, 0])
    if fault == "missing":
        stamps = stamps[3:]
    else:
        stamps = (stamps[0], str(now + 1 if fault == "future" else 0), *stamps[2:])
    code, data = run(packet, monkeypatch, capsys, age=None, extra=(*stamps, LIMIT, "0"))
    assert code == 2 and "export_skew" in data["untested"]
    assert data["export_skew"] == dict(
        max_skew_seconds=0, skew_seconds=None, earliest=[], latest=[], within_limit=None
    )
    assert "parser" not in data and "rules" in data


def test_a_tight_window_does_not_restore_expired_measurements(packet, now, monkeypatch, capsys):
    code, data = run(
        packet, monkeypatch, capsys, age=None, extra=(*clocks(now, [31 * 86400] * 4), LIMIT, "0")
    )
    assert code == 2 and data["export_skew"]["within_limit"] is True
    assert "parser" not in data and "rules" not in data and data["expires_at"] is None


@pytest.mark.parametrize("mode", ["shared", "no_dates", "negative", "repeated"])
def test_ambiguous_or_invalid_policy_never_grades(packet, now, monkeypatch, capsys, mode):
    args = () if mode in ("shared", "no_dates") else clocks(now, [0] * 4)
    options = (LIMIT, "-1" if mode == "negative" else "0")
    if mode == "repeated":
        options += (LIMIT, "60")
    code, data = run(
        packet, monkeypatch, capsys, age=0 if mode == "shared" else None, extra=args + options
    )
    assert code == 2 and "policy" in data["untested"]
    assert "rules" not in data and "plan" not in data


def test_existing_separate_dates_stay_opt_in(packet, now, monkeypatch, capsys):
    code, data = run(packet, monkeypatch, capsys, age=None, extra=clocks(now, [0, 0, 3600, 3600]))
    assert code == 0 and "export_skew" not in data
