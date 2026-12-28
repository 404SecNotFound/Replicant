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
"""Trace how missing exact observations change the eighth callback in each history."""

import json
import sys

import pytest

from tools import specificity as sp
from tools import telemetry_gaps


@pytest.fixture(scope="module")
def histories():
    fixtures = {}
    for ongoing in (False, True):
        data, truth, _ = sp._fixture(1337, ongoing=ongoing)
        fixtures[ongoing] = truth["cases"], sp.reference(data)
    return fixtures


@pytest.fixture
def review(histories, tmp_path, monkeypatch, capsys):
    def run(*, ongoing=False, change=None, history=None):
        cases, export = histories[ongoing if history is None else history]
        payload = export.model_dump()
        payload.update(alerts=[], rule_revision="private-rule")
        events = payload["events"]

        def rows(index, *, warmup=False):
            return [
                r
                for r in events
                if r["src"] == cases[index - 1]["src"] and (r["eventtime"] < sp.START) == warmup
            ]

        if change:
            change(payload, rows)
        events.reverse()
        payload["parsed_events"] = len(events)
        path = tmp_path / "private-export.json"
        path.write_text(json.dumps(payload))
        monkeypatch.setattr(
            sys, "argv", ["telemetry_gaps", str(path), *(["--ongoing"] if ongoing else [])]
        )
        code = telemetry_gaps.main()
        output = capsys.readouterr()
        assert not output.err and "private-" not in output.out and str(tmp_path) not in output.out
        assert all(c[k] not in output.out for c in cases for k in ("src", "dst"))
        report = json.loads(output.out)
        assert report["detection"] == "not_run"
        assert code == {"match": 0, "gaps": 1, "inconclusive": 2}[report["verdict"]]
        assert ("ongoing" if ongoing else "standard") in report["scope"]
        return report

    return run


@pytest.mark.parametrize("ongoing", [False, True])
def test_all_cases_on_time_despite_reordering_and_no_alerts(review, ongoing):
    data = review(ongoing=ongoing)
    assert data["verdict"] == "match"
    assert data["eligibility"] == dict(
        on_time=12, delayed=0, lost=0, max_delay_seconds=0, affected=[]
    )


@pytest.mark.parametrize("ongoing", [False, True])
@pytest.mark.parametrize("position", [0, 7])
def test_duplicate_never_hides_a_delayed_eighth_callback_or_a_loss(review, ongoing, position):
    def replace(payload, rows):
        for i in (1, 2):
            group = rows(i)
            group[position].update(group[1])

    data = review(ongoing=ongoing, change=replace)
    assert data["verdict"] == "gaps" and data["missing"] == data["duplicate_excess"] == 2
    assert data["positive_below_eight_exact"] == 1
    impact = data["eligibility"]
    assert (impact["on_time"], impact["delayed"], impact["lost"]) == (10, 1, 1)
    assert impact["max_delay_seconds"] == 68
    assert impact["affected"] == [
        dict(
            case=1,
            role="ongoing" if ongoing else "callback",
            exact_rows=29,
            status="delayed",
            delay_seconds=68,
        ),
        dict(case=2, role="minimum", exact_rows=7, status="lost", delay_seconds=None),
    ]


def test_later_loss_and_benign_and_warmup_rows_do_not_shift_eligibility(review):
    def drop(payload, rows):
        for row in (rows(1)[8], rows(1, warmup=True)[0], rows(3)[0]):
            payload["events"].remove(row)

    data = review(ongoing=True, change=drop)
    assert data["verdict"] == "gaps" and data["missing"] == 3
    assert data["eligibility"]["on_time"] == 12 and data["eligibility"]["affected"] == []


def test_changed_values_and_missing_rows_can_delay_more_than_one_interval(review):
    def drop(payload, rows):
        first, second = rows(1)[:2]
        first["out_bytes"] += 1
        second["dst"] = "private-replacement"
        payload["complete"] = False

    data = review(change=drop)
    assert data["verdict"] == "inconclusive" and data["issues"] == ["incomplete_export"]
    assert data["eligibility"]["max_delay_seconds"] == 136
    assert data["eligibility"]["affected"][0]["exact_rows"] == 28


def test_warmup_cannot_rescue_any_positive(review):
    def drop(payload, rows):
        payload["events"][:] = [r for r in payload["events"] if r["eventtime"] < sp.START]

    data = review(ongoing=True, change=drop)
    assert data["eligibility"]["lost"] == data["positive_below_eight_exact"] == 12
    assert data["eligibility"]["max_delay_seconds"] is None
    assert all(
        r["exact_rows"] == 0 and r["delay_seconds"] is None for r in data["eligibility"]["affected"]
    )


@pytest.mark.parametrize("ongoing", [False, True])
def test_wrong_history_withholds_impact(review, ongoing):
    data = review(ongoing=ongoing, history=not ongoing)
    assert data["issues"] == ["fixture_mismatch"] and "eligibility" not in data


@pytest.mark.parametrize("events", [None, [{"src": "private-malformed"}]])
def test_no_estimate_for_unverified_events(review, events):
    data = review(change=lambda payload, rows: payload.update(events=events))
    assert data["verdict"] == "inconclusive" and "eligibility" not in data
