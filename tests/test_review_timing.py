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
"""Only compare private review times when the two decisions are separately timed."""

import json
import sys

import pytest

from tests.test_rep001_review import NOW, edit, fill, run
from tests.test_rep001_review import packet as packet
from tools import rep001_review


def update(root, method, side, **changes):
    path = root / f"{method}.json"
    row = json.loads(path.read_bytes())[side]
    edit(path, **{side: {**row, **changes}})


@pytest.mark.parametrize("offset", [0, 5, 20, 50])
def test_flag_time_and_decision_totals_are_separate(packet, offset):
    fill(packet)
    update(packet, "assisted", "b", flagged_at=NOW - 100 + offset)
    report = run(packet)
    assert report["timing"] == dict(
        status="comparable",
        overlapping_methods=[],
        normal_minus_assisted=dict(seconds_to_flag=20 - offset, decision_seconds=60),
    )
    assert report["normal_minus_assisted_seconds"] == {"a": 30, "b": 30}


@pytest.mark.parametrize("methods", [["normal"], ["assisted"], ["normal", "assisted"]])
def test_overlap_keeps_correctness_but_withholds_speed_credit(packet, methods):
    fill(packet)
    for method in methods:
        update(packet, method, "a", decided_at=NOW - 99)
    result = run(packet)
    assert result["normal"]["all_correct"] and result["assisted"]["all_correct"]
    assert result["timing"] == dict(
        status="overlap", overlapping_methods=methods, normal_minus_assisted=None
    )
    assert result["normal_minus_assisted_seconds"] is None


@pytest.mark.parametrize("reverse", [True, False])
def test_adjacent_decisions_in_either_order_are_comparable(packet, reverse):
    fill(packet)
    if reverse:
        update(packet, "assisted", "a", started_at=NOW - 50, decided_at=NOW)
    else:
        update(packet, "assisted", "a", started_at=NOW - 150, decided_at=NOW - 100)
    result = run(packet)
    assert result["timing"]["normal_minus_assisted"]["decision_seconds"] == 60


def test_reversed_regression_uses_the_actual_flag(packet):
    (packet / "a").rename(packet / "tmp")
    (packet / "b").rename(packet / "a")
    (packet / "tmp").rename(packet / "b")
    fill(packet)
    for method in ("normal", "assisted"):
        path = packet / f"{method}.json"
        data = json.loads(path.read_bytes())
        edit(path, a=data["b"], b=data["a"])
    update(packet, "normal", "a", flagged_at=NOW - 63)
    report = run(packet)
    assert report["regressed_revision"] == "a"
    assert report["timing"]["normal_minus_assisted"]["seconds_to_flag"] == 17


@pytest.mark.parametrize("fault", ["gap", "flag", "approval"])
def test_wrong_answers_never_earn_a_timing_comparison(packet, fault):
    fill(packet)
    if fault == "gap":
        edit(packet / "assisted.json", gap="quiet")
    elif fault == "flag":
        update(packet, "normal", "b", flagged_at=None)
    else:
        update(packet, "normal", "a", decision="withhold")
    report = run(packet)
    assert report["timing"]["status"] == "incorrect"
    assert report["timing"]["normal_minus_assisted"] is None
    assert report["normal_minus_assisted_seconds"] is None


def test_repeated_form_rejected_before_reading_private_files(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rep001_review, "_packet", lambda *_: pytest.fail("opened evidence"))
    monkeypatch.setattr(
        sys, "argv", ["review", str(tmp_path), "--form", "normal", "--form", "assisted"]
    )
    assert rep001_review.main() == 2
    data = json.loads(capsys.readouterr().out)
    assert data["stage"] == "options" and "packet_sha256" not in data


def test_blank_form_does_not_reveal_the_regression(packet):
    form = run(packet, "normal")
    assert "timing" not in form and "regressed_revision" not in form
