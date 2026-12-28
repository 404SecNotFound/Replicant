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
"""Verify the exact integer window bounds independently of requested sample windows."""

import random

import pytest

from tests.test_count_windows import run
from tests.test_parser_counts import fixture as fixture
from tests.test_parser_counts import run as parser
from tools import count_windows as cw

RANGE = "--window-range"


def test_shortest_window_matches_direct_enumeration_on_unsorted_repeated_values():
    rng = random.Random(1337)
    for _ in range(60):
        hits = [(rng.randrange(10), line, rng.randrange(5)) for line in range(1, 18)]
        for count in range(1, 7):
            window = cw._shortest(hits, count)
            expected = next(
                (
                    seconds
                    for seconds in range(1, 11)
                    if any(
                        len({v for t, _, v in hits if end - seconds < t <= end}) >= count
                        for end in range(10)
                    )
                ),
                None,
            )
            assert (None if window is None else window["window_seconds"]) == expected
            if window:
                start, end = hits[window["start_line"] - 1], hits[window["end_line"] - 1]
                assert end[0] - start[0] + 1 == expected
                assert len({v for t, n, v in hits if start[:2] <= (t, n) <= end[:2]}) == count


def test_ties_use_earliest_crossing_and_open_lower_edge():
    hits = [(61, 4, 3), (1, 1, 1), (2, 2, 1), (60, 3, 2), (61, 5, 4)]
    assert cw._shortest(hits, 3) == dict(window_seconds=2, start_line=3, end_line=5)
    assert cw._shortest(hits[:4], 3) == dict(window_seconds=60, start_line=2, end_line=4)
    assert cw._shortest(hits, 1) == dict(window_seconds=1, start_line=1, end_line=1)


@pytest.mark.parametrize("technique", ["REP-002", "REP-003", "REP-010"])
def test_exact_boundary_predictions_agree_with_full_rescoring(monkeypatch, capsys, technique):
    report = run(monkeypatch, capsys, technique, RANGE)
    span = report["window_range"]
    lower, upper = span["minimum_seconds"], span["maximum_seconds"]
    assert span["status"] == "available" and 1 <= lower <= 60
    assert span["positive"]["window_seconds"] == lower
    assert span["positive"]["vendor"] == "fortigate"
    assert span["positive"]["seed"] == 1337 and span["positive"]["intensity"] == "low"
    run(monkeypatch, capsys, technique, "--window-seconds", str(lower), code=0)
    if technique == "REP-010":
        assert lower == 1 and upper is None
        assert span["positive"]["end_line"] == 6
    else:
        assert lower > 1
        run(monkeypatch, capsys, technique, "--window-seconds", str(lower - 1), code=1)
    if upper is None:
        assert span["benign"] is None
        run(monkeypatch, capsys, technique, "--window-seconds", "9999999", code=0)
    else:
        assert upper >= 60 and span["benign"]["window_seconds"] == upper + 1
        run(monkeypatch, capsys, technique, "--window-seconds", str(upper), code=0)
        run(monkeypatch, capsys, technique, "--window-seconds", str(upper + 1), code=1)


def test_one_common_range_for_every_sample_without_pooling_or_reparsing(monkeypatch, capsys):
    parse = cw.parse_cef_line
    seen = 0

    def observe(line):
        nonlocal seen
        seen += 1
        return parse(line)

    monkeypatch.setattr(cw, "parse_cef_line", observe)
    flags = ["--seed", "42", "--intensity", "medium"]
    data = run(monkeypatch, capsys, "REP-003", RANGE, *flags, "--window-seconds", "1", code=1)
    assert seen == 3 * sum(plan["events"] for plan in data["plans"])
    limits = data["window_range"]
    assert limits["status"] == "available"
    a, b = limits["minimum_seconds"], limits["maximum_seconds"]
    assert (a, b) == (12, 66)
    options = [x for s in (a - 1, a, b, b + 1) for x in ("--window-seconds", str(s))]
    checked = run(monkeypatch, capsys, "REP-003", *flags, *options, code=1)
    assert "window_range" not in checked
    short, first, last, long = checked["windows"]
    assert short["missed_samples"] > 0 and long["noisy_samples"] > 0
    assert first["verdict"] == last["verdict"] == "pass"


@pytest.mark.parametrize("threshold,status", [("1", "conflict"), ("257", "unreachable")])
def test_impossible_counts_do_not_suggest_a_window(monkeypatch, capsys, threshold, status):
    result = run(monkeypatch, capsys, "REP-003", RANGE, "--threshold", threshold, code=1)
    bounds = result["window_range"]
    assert bounds["status"] == status and "minimum_seconds" not in bounds
    if status == "conflict":
        assert bounds["positive"]["window_seconds"] == bounds["benign"]["window_seconds"] == 1
    else:
        assert bounds["sample"]["seed"] == 1337


def test_one_corrupt_profile_withholds_the_entire_interval(monkeypatch, capsys):
    parse = cw.parse_cef_line

    def corrupt(line):
        fields = parse(line)
        if fields["device_vendor"] == "Check Point":
            fields.pop("src")
        return fields

    monkeypatch.setattr(cw, "parse_cef_line", corrupt)
    data = run(monkeypatch, capsys, "REP-010", RANGE, "--seed", "42", code=1)
    assert data["window_range"] == dict(status="field_blocker")
    assert data["windows"][0]["reason"] == "field_blocker"


def test_normalized_export_and_local_cef_agree_on_original_source_lines(
    fixture, monkeypatch, capsys
):
    direct = run(monkeypatch, capsys, "REP-003", RANGE, "--vendor", "fortigate")
    data = parser(fixture, monkeypatch, capsys, "--count-review", RANGE, code=0)
    interval = data["count_review"]["window_range"]
    for key in ("positive", "benign"):
        assert interval[key] == {
            k: direct["window_range"][key][k] for k in ("window_seconds", "start_line", "end_line")
        }
    assert interval["minimum_seconds"] == direct["window_range"]["minimum_seconds"]
    assert interval["maximum_seconds"] == direct["window_range"]["maximum_seconds"]
    fixture[1]["events"][0]["fields"]["dpt"] += 1
    failed = parser(fixture, monkeypatch, capsys, "--count-review", RANGE, code=1)
    assert "count_review" not in failed


def test_range_requires_count_mode_on_saved_exports(fixture, monkeypatch, capsys):
    data = parser(fixture, monkeypatch, capsys, RANGE, code=2)
    assert "count_review" not in data and data["verdict"] == "inconclusive"
