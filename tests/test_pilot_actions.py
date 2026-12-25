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
"""Operator recommendations must preserve private pilot verdicts and evidence priority."""

import json
import sys

import pytest

from tests.test_rep001_pilot import NOW, make_pair
from tools import rep001_pilot as pilot


def edit(root, name, mutate):
    path = root / f"{name}.json"
    payload = json.loads(path.read_bytes())
    mutate(payload)
    path.write_text(json.dumps(payload))


@pytest.fixture
def check(tmp_path, monkeypatch, capsys):
    make_pair(tmp_path)
    edit(tmp_path, "scope", lambda r: r.update(owner="private-owner"))

    def run(*options, code=2, now=NOW):
        monkeypatch.setattr(pilot.time, "time", lambda: now)
        monkeypatch.setattr(sys, "argv", ["pilot", str(tmp_path), *options])
        assert pilot.main() == code
        full = json.loads(capsys.readouterr().out)
        monkeypatch.setattr(sys, "argv", ["pilot", str(tmp_path), "--actions-only", *options])
        assert pilot.main() == code
        captured = capsys.readouterr()
        assert not captured.err and "private-" not in captured.out and "RUN-" not in captured.out
        assert "input_sha256" not in captured.out and 'revision":' not in captured.out
        result = json.loads(captured.out)
        assert result["verdict"] == full["verdict"]
        assert result["measured_verdict"] == full.get("measured_verdict", full["verdict"])
        actions = result["actions"]
        assert [a["priority"] for a in actions] == sorted(a["priority"] for a in actions)
        assert all(a["recommendation"] and a["verify"] for a in actions)
        assert "actions" not in full
        return actions

    return run


def test_pass_has_no_work(check):
    assert check(code=0) == []


def test_global_problems_take_precedence(tmp_path, check):
    edit(tmp_path, "negative.manifest", lambda m: m.update(target="private-other"))
    edit(tmp_path, "positive", lambda r: r.update(alerts=[]))
    actions = check()
    assert [(a["control"], a["code"]) for a in actions] == [("pair", "pair")]
    assert actions[0]["issues"] == ["collector_mismatch"]


@pytest.mark.parametrize(
    ("name", "change", "code"),
    [
        ("positive.manifest", dict(rate=None), "manifest"),
        ("positive.manifest", dict(params={}), "plan"),
        ("positive", dict(complete=False), "observation"),
        ("positive", dict(run_id="private-wrong"), "observation"),
        ("scope", dict(state_isolated=False), "preconditions"),
        ("positive", dict(events=[{"private-secret": "private-data"}]), "inputs"),
    ],
)
def test_invalid_evidence_recommends_repair_before_scoring(tmp_path, check, name, change, code):
    edit(tmp_path, name, lambda r: r.update(change))
    [action] = check()
    assert action["priority"] == 1 and action["code"] == code


def test_observation_shows_shortfall_without_raw_query_dates(tmp_path, check):
    edit(tmp_path, "negative", lambda r: r.update(observed_through=r["observed_through"] - 45))
    [action] = check()
    assert action["issues"] == ["short_window"] and action["shortfall_seconds"] == 45
    assert "observed_through" not in action


def test_receipt_precedes_measured_positive_miss(tmp_path, check):
    edit(tmp_path, "negative", lambda r: r.update(raw_count=14))
    edit(tmp_path, "positive", lambda r: r.update(alerts=[]))
    actions = check(code=1)
    assert [(a["priority"], a["control"], a["code"]) for a in actions] == [
        (1, "negative", "receipt"),
        (2, "positive", "missed_positive"),
    ]
    assert actions[0]["receipt_delta"] == -2


def test_mapping_lists_only_changed_field_names(tmp_path, check):
    edit(tmp_path, "negative", lambda r: r["events"][0].update(src="private-address", dpt=1000))
    [row] = check(code=1)
    assert row["code"] == "mapping" and row["fields"] == ["dpt", "src"]
    assert row["missing"] == row["unexpected"] == 1


@pytest.mark.parametrize(
    "mode", ["reused_alert", "alert_identity", "alert_before_eighth_event", "benign_alert"]
)
def test_alert_identity_before_rule_recommendations(tmp_path, check, mode):
    def benign(data):
        event = data["events"][0]
        data["alerts"] = [
            dict(
                alert_id="positive" if mode == "reused_alert" else "private-alert",
                rule_id=data["revision"]["rule_id"],
                rule_revision=data["revision"]["rule_revision"],
                fired_at=event["eventtime"],
                **{k: event[k] for k in ("run_id", "src", "dst", "dpt")},
            )
        ]

    if mode in ("benign_alert", "reused_alert"):
        edit(tmp_path, "negative", benign)
    elif mode == "alert_identity":
        edit(tmp_path, "positive", lambda r: r["alerts"][0].update(src="private-wrong"))
    else:
        edit(
            tmp_path,
            "positive",
            lambda r: r["alerts"][0].update(fired_at=r["events"][-1]["eventtime"]),
        )
    [row] = check(code=1 if mode == "benign_alert" else 2)
    assert row["code"] == mode and row["priority"] == (2 if mode == "benign_alert" else 1)


def test_both_timing_and_repeat_breaches_are_actionable(tmp_path, check):
    def extra(r):
        r["alerts"].append(dict(r["alerts"][0], alert_id="private-extra"))

    edit(tmp_path, "positive", extra)
    actions = check("--max-delay-seconds", "2", "--max-positive-repeats", "0", code=1)
    assert [(a["priority"], a["code"], a["observed"], a["maximum"]) for a in actions] == [
        (3, "delay_seconds", 3, 2),
        (3, "positive_repeats", 1, 0),
    ]


def test_stale_observation_requires_refresh_before_tuning(tmp_path, check):
    [row] = check("--max-days", "1", "--max-delay-seconds", "0", now=NOW + 86400)
    assert row["priority"] == 1 and row["code"] == "refresh"
    edit(tmp_path, "positive", lambda r: r.update(alerts=[]))
    actions = check("--max-days", "1", code=1, now=NOW + 86400)
    assert [a["code"] for a in actions] == ["refresh", "missed_positive"]


def test_invalid_limits_stop_before_access(check, monkeypatch):
    monkeypatch.setattr(pilot, "review", lambda *_: pytest.fail("opened evidence"))
    [row] = check("--max-days", "1", "--max-days", "7")
    assert row["code"] == "limits"
