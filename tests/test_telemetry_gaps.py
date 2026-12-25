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
"""Diagnose incomplete REP-001 telemetry without awarding alert credit."""

import json
import sys

import pytest

from tools import specificity as sp


@pytest.fixture(scope="module")
def fixture():
    data, truth, _ = sp._fixture(1337)
    return truth, sp.reference(data)


@pytest.fixture
def check(tmp_path, monkeypatch, capsys, fixture):
    truth, export = fixture
    path = tmp_path / "private-export.json"

    def invoke(update=None, seed=1337, raw=None):
        from tools import telemetry_gaps as gaps

        payload = export.model_dump()
        if update:
            update(payload, truth)
        path.write_bytes(raw if raw is not None else json.dumps(payload).encode())
        before = path.read_bytes()
        monkeypatch.setattr(sys, "argv", ["gaps", str(path), "--seed", str(seed)])
        code = gaps.main()
        output = capsys.readouterr()
        assert not output.err and "private-" not in output.out
        assert path.read_bytes() == before
        report = json.loads(output.out)
        assert report["detection"] == "not_run"
        assert code == {"match": 0, "gaps": 1, "inconclusive": 2}[report["verdict"]]
        return report

    return invoke


def test_reordering_is_harmless_and_alerts_are_never_scored(check):
    def reorder(data, truth):
        data["events"].reverse()
        data.update(alerts=[], rule_revision="private-rule")

    result = check(reorder)
    assert result["verdict"] == "match"
    assert result["exact_rows"] == result["expected_rows"] == result["observed_rows"] == 820
    assert result["positive_below_eight_exact"] == result["missing"] == 0
    assert result["affected_by_role"] == {} and result["field_differences"] == {}


def take(data, truth, role, history=False):
    src = next(case["src"] for case in truth["cases"] if case["role"] == role)
    return next(
        row
        for row in data["events"]
        if row["src"] == src and (row["eventtime"] < sp.START) == history
    )


def test_duplicate_replaces_eighth_event_and_preserves_total(check):
    def replace(data, truth):
        row = take(data, truth, "minimum")
        row.update(
            next(
                other for other in data["events"] if other is not row and other["src"] == row["src"]
            )
        )

    result = check(replace)
    assert result["verdict"] == "gaps"
    assert result["duplicate_excess"] == result["missing"] == result["unexpected"] == 1
    assert result["positive_below_eight_exact"] == 1
    assert result["expected_rows"] == result["observed_rows"] == 820
    assert result["affected_by_role"] == dict(minimum=1)
    assert result["missing_by_window"] == dict(warmup=0, evaluation=1)


def test_lost_history_separate_from_positive_eligibility(check):
    def lose(data, truth):
        data["events"].remove(take(data, truth, "scheduled_service", True))
        data["parsed_events"] -= 1

    row = check(lose)
    assert row["verdict"] == "gaps" and row["missing"] == 1
    assert row["missing_by_window"] == dict(warmup=1, evaluation=0)
    assert row["affected_by_role"] == dict(scheduled_service=1)
    assert row["positive_below_eight_exact"] == 0


@pytest.mark.parametrize("field", ["src", "dst", "dpt", "eventtime", "proto", "out_bytes"])
def test_mapped_value_drift_does_not_echo_values(check, field):
    def drift(data, truth):
        target = take(data, truth, "callback")
        target[field] = "private-wrong" if field in ("src", "dst") else target[field] + 1

    report = check(drift)
    assert report["field_differences"] == {field: dict(missing=1, unexpected=1)}
    assert report["exact_rows"] == 819 and report["positive_below_eight_exact"] == 0


def test_preserved_histograms_cannot_hide_broken_row_associations(check):
    def swap(data, truth):
        left = take(data, truth, "minimum")
        right = take(data, truth, "workstation")
        assert left["eventtime"] != right["eventtime"]
        left["eventtime"], right["eventtime"] = right["eventtime"], left["eventtime"]

    report = check(swap)
    assert report["field_differences"] == {}
    assert report["verdict"] == "gaps" and report["missing"] == report["unexpected"] == 2
    assert report["positive_below_eight_exact"] == 1


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        (dict(complete=False), "incomplete_export"),
        (dict(observed_from=sp.START), "late_query_start"),
        (dict(observed_through=sp.END - 2), "short_window"),
        (dict(parsed_events=821), "parsed_count_mismatch"),
    ],
)
def test_partial_observations_still_describe_missing_rows(check, change, issue):
    def partial(data, truth):
        data.update(change)
        data["events"].pop()

    row = check(partial)
    assert row["verdict"] == "inconclusive" and issue in row["issues"] and row["missing"] == 1


@pytest.mark.parametrize(
    "mode",
    ["wrong_seed", "no_rows", "invalid_field", "duplicate_json", "wrong_digest", "missing_field"],
)
def test_unbound_and_malformed_inputs_never_score(check, mode):
    def invalidate(data, truth):
        if mode == "no_rows":
            data.pop("events")
        elif mode == "invalid_field":
            data["events"][0].update(proto=True)
        elif mode == "missing_field":
            del data["events"][0]["dpt"]
        elif mode == "wrong_digest":
            data.update(telemetry_sha256="private-digest")

    report = check(
        invalidate,
        seed=42 if mode == "wrong_seed" else 1337,
        raw=b'{"private-key":1,"private-key":2}' if mode == "duplicate_json" else None,
    )
    assert report["verdict"] == "inconclusive" and "exact_rows" not in report
    if mode in ("invalid_field", "missing_field"):
        assert report["invalid_event_fields"] == {
            ("proto" if mode == "invalid_field" else "dpt"): 1
        }


def test_unexpected_row_alone_cannot_pass_or_reduce_expected_counts(check):
    def add(data, truth):
        data["events"].append(dict(data["events"][0], src="private-extra"))
        data["parsed_events"] += 1

    report = check(add)
    assert report["verdict"] == "gaps" and report["unexpected"] == 1
    assert report["missing"] == report["positive_below_eight_exact"] == 0


def test_no_events_distinct_from_no_events_array(check):
    def empty(data, truth):
        data.update(events=[], parsed_events=0)

    row = check(empty)
    assert row["verdict"] == "gaps" and row["positive_below_eight_exact"] == 12
    assert row["missing"] == 820 and sum(row["affected_by_role"].values()) == 30
