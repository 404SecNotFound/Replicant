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
"""The queue trial must expose missed ongoing positives on the same inputs as services."""

import json
import sys
from collections import Counter

import pytest

from tools import cadence_trial as trial
from tools import specificity as sp


@pytest.mark.parametrize("seed", [1337, 42, 2026])
def test_ongoing_pairs_match_in_both_windows_without_changing_scored_events(seed):
    base, original, original_events = sp._fixture(seed)
    data, truth, events = sp._fixture(seed, ongoing=True)
    assert sp._fixture(seed, ongoing=True) == (data, truth, events)
    assert data != base and b"ongoing" not in data and b"scheduled_service" not in data
    assert Counter(r for r in events if r.eventtime >= sp.START) == Counter(
        r for r in original_events if r.eventtime >= sp.START
    )
    assert len(truth["cases"]) == len(original["cases"]) == 30

    def shape(case):
        return [(r.eventtime, r.out_bytes, r.proto, r.dpt) for r in events if r.src == case["src"]]

    positives = [c for c in truth["cases"] if c["role"] == "ongoing"]
    services = [c for c in truth["cases"] if c["role"] == "scheduled_service"]
    assert len(positives) == len(services) == 6
    for case, service in zip(positives, services, strict=True):
        assert case["positive"] and not service["positive"]
        assert case["src"] != service["src"] and shape(case) == shape(service)
        assert len([t for t, *_ in shape(case) if t < sp.START]) >= 8
        assert case["eligible"] == [t for t, *_ in shape(case) if t >= sp.START][7]


@pytest.mark.parametrize("seed", [1337, 42, 2026])
def test_primary_alone_misses_six_and_both_queues_retain_all(tmp_path, monkeypatch, capsys, seed):
    root = tmp_path / "trial"
    monkeypatch.setattr(sys, "argv", ["trial", str(root), "--seed", str(seed), "--ongoing"])
    assert trial.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report == json.loads((root / "summary.json").read_bytes())
    assert report["verdict"] == "fail" and report["detection"] == "not_run"
    assert report["all_alerts_retained"] and report["primary_misses"] == 6
    assert report["review_positive_cases"] == 6 and report["both_queues_misses"] == 0
    assert report["primary_alerts"] == 6 and report["review_alerts"] == 12
    result = json.loads((root / "comparison.json").read_bytes())
    assert result["verdict"] == "regression"
    assert Counter((c["role"], c["change"]) for c in result["changes"]) == {
        ("ongoing", "missed_positive"): 6,
        ("scheduled_service", "fewer_false_alerts"): 6,
    }
    truth = json.loads((root / "truth.json").read_bytes())
    reference = sp.Export.model_validate_json((root / "reference.json").read_bytes())
    assert reference.events and sp.score(truth, reference)["missed_positive_cases"] == []
    assert report["telemetry_sha256"] != sp.dataset(seed)[1]["telemetry_sha256"]


def test_discarded_review_rows_are_not_credited_to_the_combined_queues(tmp_path, monkeypatch):
    partition = trial.partition

    def broken(events, alerts):
        kept, _ = partition(events, alerts)
        return kept, []

    monkeypatch.setattr(trial, "partition", broken)
    summary = trial.trial(tmp_path / "changed", 1337, ongoing=True)
    assert not summary["all_alerts_retained"]
    assert summary["both_queues_misses"] == 6 and summary["review_positive_cases"] == 0


def test_default_fixture_digest_and_trial_are_unchanged(tmp_path):
    summary = trial.trial(tmp_path / "default", 1337)
    assert (
        summary["telemetry_sha256"]
        == "8fea789915e51173e8cd837d2237707e15941e5776414b997d5448ee2b477127"
    )
    assert summary["verdict"] == "pass" and summary["primary_misses"] == 0
    assert "both_queues_misses" not in summary
