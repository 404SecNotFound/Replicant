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
"""Exercise prioritization without erasing any synthetic reference alert."""

import json
import sys
from collections import Counter

import pytest

from tools import specificity as sp


@pytest.mark.parametrize("seed", [1337, 42, 2026])
def test_trial_retains_every_alert_and_every_positive(tmp_path, monkeypatch, capsys, seed):
    from tools import cadence_trial as trial

    root = tmp_path / "trial"
    monkeypatch.setattr(sys, "argv", ["trial", str(root), "--seed", str(seed)])
    assert trial.main() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary == json.loads((root / "summary.json").read_bytes())
    assert summary["detection"] == "not_run" and summary["seed"] == seed
    data, truth, expected = sp._fixture(seed)
    baseline = sp.Export.model_validate_json((root / "reference.json").read_bytes())
    primary = sp.Export.model_validate_json((root / "primary.json").read_bytes())
    assert baseline == sp.reference(data)
    assert (root / "telemetry.cef").read_bytes() == data
    assert json.loads((root / "truth.json").read_bytes()) == truth
    review = json.loads((root / "review.json").read_bytes())
    assert len(review) == 6
    alerts = [sp.Alert.model_validate(row["alert"]) for row in review]
    assert all(row["prior_events"] >= 8 and row["current_events"] >= 8 for row in review)
    assert Counter(a.model_dump_json() for a in alerts + primary.alerts) == Counter(
        a.model_dump_json() for a in baseline.alerts
    )
    report = sp.compare(truth, expected, baseline, primary)
    assert report["verdict"] == "no_regression" and len(primary.alerts) == 12
    assert report["candidate"]["missed_positive_cases"] == []
    assert report["candidate"]["false_alerts"] == 0
    assert {c["role"] for c in report["changes"]} == {"scheduled_service"}
    assert summary["reference_alerts"] == 18 and summary["primary_alerts"] == 12
    assert summary["review_alerts"] == 6 and summary["verdict"] == "pass"
    assert summary["prior_activity_risk"] == 6


def rows():
    return [
        sp.Event(
            src="fixture",
            dst="remote",
            dpt=443,
            proto=6,
            eventtime=sp.START + i * 60,
            out_bytes=500,
        )
        for i in range(-8, 8)
    ]


@pytest.mark.parametrize(
    "change",
    [
        "short",
        "stale",
        "gap",
        "bytes",
        "protocol",
        "irregular",
        "duplicates",
        "zero",
        "early",
        "outside",
    ],
)
def test_keep_weak_or_changed_history_in_primary(change):
    from tools.cadence_trial import continuity

    events = rows()
    assert continuity(events[::-1]) is not None
    if change == "short":
        events.pop(0)
    elif change == "stale":
        events[:8] = [e.model_copy(update=dict(eventtime=e.eventtime - 60)) for e in events[:8]]
    elif change == "gap":
        events[8:] = [
            e.model_copy(update=dict(eventtime=sp.START + i * 90)) for i, e in enumerate(events[8:])
        ]
    elif change == "bytes":
        events[8:] = [e.model_copy(update=dict(out_bytes=800)) for e in events[8:]]
    elif change == "protocol":
        events[0] = events[0].model_copy(update=dict(proto=17))
    elif change == "irregular":
        events[2] = events[2].model_copy(update=dict(eventtime=events[2].eventtime + 55))
    elif change == "duplicates":
        events[0] = events[1]
    elif change == "zero":
        events[0] = events[0].model_copy(update=dict(out_bytes=0))
    elif change == "early":
        events[0] = events[0].model_copy(update=dict(eventtime=sp.START - 901))
    else:
        events[-1] = events[-1].model_copy(update=dict(eventtime=sp.END))
    assert continuity(events) is None


def test_existing_alert_on_a_positive_with_identical_history_still_needs_review():
    from tools.cadence_trial import partition

    # Deliberately supply no labels. An ongoing positive can look identical.
    events = rows()
    alert = sp.Alert(alert_id="ongoing", src="fixture", dst="remote", dpt=443, fired_at=sp.END - 1)
    primary, review = partition(events, [alert])
    assert primary == [] and review[0]["alert"] == alert.model_dump()
    other = [e.model_copy(update=dict(dpt=444)) for e in events[:8]]
    assert partition(other + events[8:], [alert]) == ([alert], [])


def test_bad_partition_fails_the_trial(tmp_path, monkeypatch, capsys):
    from tools import cadence_trial as trial

    monkeypatch.setattr(trial, "partition", lambda events, alerts: (alerts[:12], []))
    monkeypatch.setattr(sys, "argv", ["trial", str(tmp_path / "broken")])
    assert trial.main() == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "fail"


def test_existing_directory_is_untouched(tmp_path, monkeypatch, capsys):
    from tools import cadence_trial as trial

    root = tmp_path / "existing"
    root.mkdir()
    marker = root / "reference.json"
    marker.write_text("retain")
    monkeypatch.setattr(sys, "argv", ["trial", str(root)])
    assert trial.main() == 2
    assert marker.read_text() == "retain" and list(root.iterdir()) == [marker]
