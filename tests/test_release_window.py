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
"""Require current REP-001 evidence through an inclusive release deadline."""

import json
import time
from datetime import datetime

import pytest

from tests.test_release_readiness import benchmark as benchmark
from tests.test_release_readiness import clocks, run
from tests.test_release_readiness import packet as packet
from tools import release_readiness

DAY = 86400
FLAG = "--valid-through"
NAMES = ["parser_baseline", "parser_candidate", "rules_baseline", "rules_candidate"]


@pytest.fixture
def now(packet, monkeypatch):
    ended = json.loads((packet[0] / "manifest.json").read_bytes())["ended_at"]
    clock = int(datetime.fromisoformat(ended).timestamp()) + 60
    monkeypatch.setattr(time, "time", lambda: clock)
    return clock


def window(until):
    return ("--max-days", "1", FLAG, str(until))


@pytest.mark.parametrize("side", range(4))
@pytest.mark.parametrize("late,expected", [(0, 0), (1, 2)])
def test_last_current_second_on_each_export(packet, now, monkeypatch, capsys, side, late, expected):
    age = [0] * 4
    age[side] = DAY - 300
    end = now + 300 + late
    code, data = run(packet, monkeypatch, capsys, age=None, extra=clocks(now, age) + window(end))
    assert code == expected and not data["failed"]
    check = data["release_window"]
    assert check["valid_through"] == end and check["covered"] == (late == 0)
    assert check["unverified"] == []
    if late:
        assert check["refresh"] == [dict(input=NAMES[side], expires_at=end, short_by_seconds=1)]
        assert "release_window" in data["untested"]
        assert data["expires_at"] is None and not data["expires_first"]
    else:
        assert check["refresh"] == []
        assert data["expires_at"] == end + 1 and data["expires_first"] == [NAMES[side]]


def test_show_every_shortfall_in_deadline_order_and_keep_ties(packet, now, monkeypatch, capsys):
    code, data = run(
        packet,
        monkeypatch,
        capsys,
        age=None,
        extra=clocks(now, [100, 60, 200, 0]) + window(now + DAY),
    )
    assert code == 2
    rows = data["release_window"]["refresh"]
    assert [r["input"] for r in rows] == [
        "rules_baseline",
        "parser_baseline",
        "plan",
        "parser_candidate",
    ]
    assert [r["short_by_seconds"] for r in rows] == [200, 100, 60, 60]
    assert data["parser"]["matched"] == 486 and data["rules"]["positive_cases"] == 12


@pytest.mark.parametrize("age,first", [(0, "plan"), (61, "exports")])
def test_shared_clock_cannot_renew_the_plan_or_the_oldest_export(
    packet, now, monkeypatch, capsys, age, first
):
    code, data = run(
        packet,
        monkeypatch,
        capsys,
        age=0,
        extra=("--observed-at", str(now - age), *window(now + DAY)),
    )
    assert code == 2
    assert data["release_window"]["refresh"][0]["input"] == first


def test_current_failure_survives_skew_and_shortfall(packet, now, monkeypatch, capsys):
    code, data = run(
        packet,
        monkeypatch,
        capsys,
        age=None,
        rule="missed",
        extra=clocks(now, [61, 0, 0, 0]) + window(now + DAY) + ("--max-skew-seconds", "60"),
    )
    assert code == 1 and "rule_regression" in data["failed"]
    assert set(data["untested"]) == {"export_skew", "release_window"}
    assert not data["release_window"]["covered"]
    assert data["expires_at"] is None


@pytest.mark.parametrize("fault", ["missing", "future", "no_file", "stale"])
def test_unassessed_evidence_never_claims_coverage(packet, now, monkeypatch, capsys, fault):
    times = clocks(now, [{"future": -1, "stale": DAY + 1}.get(fault, 0), 0, 0, 0])
    if fault == "missing":
        times = times[3:]
    code, data = run(
        packet, monkeypatch, capsys, parser=fault != "no_file", age=None, extra=times + window(now)
    )
    assert code == 2 and "rules" in data and "parser" not in data
    assert data["release_window"]["covered"] is None
    assert "parser" in data["release_window"]["unverified"]
    assert data["expires_at"] is None


@pytest.mark.parametrize("extra", [("-1",), ("past",), ("future", FLAG, "future")])
def test_invalid_or_repeated_deadline_rejected_before_measurement(
    packet, now, monkeypatch, capsys, extra
):
    monkeypatch.setattr(release_readiness, "_plan", lambda *_: pytest.fail("opened pack"))
    flags = [str({"past": now - 1, "future": now + 60}.get(key, key)) for key in extra]
    code, data = run(packet, monkeypatch, capsys, extra=(FLAG, *flags))
    assert code == 2 and "policy" in data["untested"] and "release_window" not in data


def test_omitted_deadline_preserves_current_behavior(packet, now, monkeypatch, capsys):
    code, data = run(packet, monkeypatch, capsys)
    assert code == 0 and "release_window" not in data
    code, data = run(packet, monkeypatch, capsys, age=DAY, extra=window(now))
    assert code == 0 and data["release_window"]["covered"] is True
