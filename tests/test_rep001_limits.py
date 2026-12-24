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
"""Age, timeliness and repeat limits for private paired reviews, using fixtures only."""

import json
import sys

import pytest

from tests.test_rep001_pilot import NOW, make_pair
from tools import rep001_pilot as pilot

ENDED = NOW - 4000 + 900


@pytest.fixture
def check(tmp_path, monkeypatch, capsys):
    make_pair(tmp_path)

    def run(*options, now=NOW, code=0):
        monkeypatch.setattr(sys, "argv", ["rep001_pilot", str(tmp_path), *options])
        monkeypatch.setattr(pilot.time, "time", lambda: now)
        assert pilot.main() == code
        report = json.loads(capsys.readouterr().out)
        assert report["verdict"] == ["pass", "fail", "inconclusive"][code]
        return report

    return run


def change(folder, control, modify):
    path = folder / f"{control}.json"
    data = json.loads(path.read_bytes())
    modify(data)
    path.write_text(json.dumps(data))


def test_no_limits_retains_original_review(tmp_path, check):
    assert check() == pilot.review(tmp_path, NOW)


def test_first_stale_second_uses_earlier_run_end_even_after_new_query(tmp_path, check):
    change(tmp_path, "negative", lambda x: x.update(observed_through=ENDED + 86400))
    current = check("--max-days", "1", now=ENDED + 86400)
    stale = check("--max-days", "1", now=ENDED + 86401, code=2)
    assert current["checks"] == {
        "age": dict(max_days=1, observed_at=ENDED, expires_at=ENDED + 86401, status="current")
    }
    assert stale["checks"]["age"]["status"] == "stale"
    assert stale["measured_verdict"] == "pass"
    assert stale["input_sha256"] == current["input_sha256"]


@pytest.mark.parametrize(("delay", "repeats", "code"), [(3, 1, 0), (2, 1, 1), (3, 0, 1), (0, 0, 1)])
def test_limits_are_inclusive_and_use_earliest_distinct_alert(
    tmp_path, check, delay, repeats, code
):
    def change_alert(data):
        alert = data["alerts"][0]
        data["alerts"].insert(0, dict(alert, alert_id="later", fired_at=alert["fired_at"] + 5))

    change(tmp_path, "positive", change_alert)
    result = check(
        "--max-delay-seconds", str(delay), "--max-positive-repeats", str(repeats), code=code
    )
    assert result["measured_verdict"] == "pass"
    assert result["checks"] == dict(
        delay_seconds=dict(maximum=delay, observed=3, passed=delay >= 3),
        positive_repeats=dict(maximum=repeats, observed=1, passed=repeats >= 1),
    )
    assert result["positive"]["matched"] == 2


def test_zero_delay_and_repeat_limits_allow_on_time_single_alert(tmp_path, check):
    def on_time(data):
        data["alerts"][0]["fired_at"] -= 3

    change(tmp_path, "positive", on_time)
    row = check("--max-delay-seconds", "0", "--max-positive-repeats", "0")
    assert all(c["passed"] and c["observed"] == 0 for c in row["checks"].values())


def test_missing_positive_stays_failed_with_unknown_delay_and_repeats(tmp_path, check):
    change(tmp_path, "positive", lambda x: x.update(alerts=[]))
    row = check("--max-delay-seconds", "5", "--max-positive-repeats", "1", code=1)
    assert row["measured_verdict"] == "fail"
    for item in row["checks"].values():
        assert item["observed"] is item["passed"] is None


def test_benign_alert_is_never_forgiven_even_when_old(tmp_path, check):
    def alert(data):
        event = data["events"][0]
        data["alerts"] = [
            dict(
                alert_id="benign",
                rule_id=data["revision"]["rule_id"],
                rule_revision=data["revision"]["rule_revision"],
                fired_at=event["eventtime"],
                **{key: event[key] for key in ["run_id", "src", "dst", "dpt"]},
            )
        ]

    change(tmp_path, "negative", alert)
    row = check("--max-positive-repeats", "0", "--max-days", "1", now=ENDED + 86401, code=1)
    assert row["measured_verdict"] == "fail"
    assert row["checks"]["age"]["status"] == "stale" and row["negative"]["matched"] == 1


@pytest.mark.parametrize("problem", ["missing", "short", "future", "duplicate"])
def test_limits_cannot_complete_a_partial_or_ambiguous_pair(tmp_path, check, problem):
    if problem == "missing":
        (tmp_path / "negative.json").rename(tmp_path / "absent.json")
    elif problem == "short":
        change(tmp_path, "negative", lambda x: x.update(complete=False))
    elif problem == "future":
        change(tmp_path, "negative", lambda x: x.update(observed_through=NOW + 1))
    else:
        change(tmp_path, "positive", lambda x: x["alerts"].extend(x["alerts"]))
    row = check("--max-days", "30", "--max-delay-seconds", "0", code=2)
    assert row["measured_verdict"] == "inconclusive"
    assert row["checks"]["delay_seconds"]["passed"] is None
    assert row["checks"]["age"]["status"] == "missing"


@pytest.mark.parametrize(
    "options",
    [
        ["--max-days", "0"],
        ["--max-delay-seconds", "-1"],
        ["--max-positive-repeats", "-1"],
        ["--max-days", "1", "--max-days", "2"],
        ["--max-delay-seconds", "0", "--max-delay-seconds", "5"],
        ["--max-positive-repeats", "1", "--max-positive-repeats", "1"],
    ],
)
def test_invalid_limits_rejected_before_reading(tmp_path, monkeypatch, capsys, options):
    monkeypatch.setattr(pilot, "review", lambda *_: pytest.fail("opened private inputs"))
    monkeypatch.setattr(sys, "argv", ["rep001_pilot", str(tmp_path), *options])
    assert pilot.main() == 2
    assert json.loads(capsys.readouterr().out) == dict(verdict="inconclusive", stage="limits")


def test_stale_pass_needs_new_evidence_even_if_an_old_alert_exceeded_a_limit(check):
    row = check("--max-delay-seconds", "1", "--max-days", "1", now=ENDED + 86401, code=2)
    assert row["checks"]["age"]["status"] == "stale"
    assert row["checks"]["delay_seconds"]["passed"] is False
    assert row["measured_verdict"] == "pass"


def test_receipt_failure_is_preserved_without_inferring_a_zero_delay(tmp_path, check):
    change(tmp_path, "positive", lambda x: x.update(raw_count=15))
    row = check("--max-delay-seconds", "0", code=1)
    assert row["positive"]["stage"] == "receipt"
    assert row["checks"]["delay_seconds"]["passed"] is None
    assert row["measured_verdict"] == "fail"
