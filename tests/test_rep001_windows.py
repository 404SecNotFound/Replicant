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
"""Synthetic, single-control query planning before a SIEM export exists."""

import json
import sys
from datetime import UTC, datetime

import pytest

from tests.test_rep001_pilot import NOW, make_pair


@pytest.fixture
def pair(tmp_path):
    return make_pair(tmp_path)


def change(path, **fields):
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **fields}))


@pytest.mark.parametrize("control", ["positive", "negative"])
@pytest.mark.parametrize(
    ("offset", "status", "code"), [(-1, "waiting", 1), (0, "elapsed", 0), (1, "elapsed", 0)]
)
def test_window_requires_only_scope_and_one_manifest(
    pair, control, offset, status, code, monkeypatch, capsys
):
    from tools import rep001_windows as windows

    data = json.loads((pair / f"{control}.json").read_bytes())
    events = sorted(row["eventtime"] for row in data["events"])
    # Force run end later than the planned events. Vary the owner's allowance.
    ended = events[-1] + 17
    stamp = datetime.fromtimestamp(ended, UTC).isoformat()
    folder = pair / "single"
    folder.mkdir()
    for name in ("scope.json", f"{control}.manifest.json"):
        (folder / name).write_bytes((pair / name).read_bytes())
    change(folder / "scope.json", settle_seconds=53, owner="private-owner")
    change(folder / f"{control}.manifest.json", ended_at=stamp, updated_at=stamp)
    before = {f.name: f.read_bytes() for f in folder.iterdir()}
    deadline = ended + 53
    now = deadline + offset
    monkeypatch.setattr(sys, "argv", ["rep001_windows", str(folder), control])
    monkeypatch.setattr(windows.time, "time", lambda: now)
    assert windows.main() == code
    expected = dict(
        control=control,
        status=status,
        detection="not_run",
        as_of=now,
        latest_query_start=events[0],
        last_event=events[-1],
        ended=ended,
        earliest_observed_through=deadline,
        seconds_remaining=max(0, -offset),
    )
    if control == "positive":
        expected["earliest_negative_start"] = deadline + 1
    assert json.loads(capsys.readouterr().out) == expected
    assert before == {f.name: f.read_bytes() for f in folder.iterdir()}


@pytest.mark.parametrize(
    ("name", "changes", "stage"),
    [
        ("scope", {"clocks_checked": False}, "preconditions"),
        ("scope", {"state_isolated": False}, "preconditions"),
        ("scope", {"settle_seconds": True}, "inputs"),
        ("positive.manifest", {"controls": "negative"}, "manifest"),
        ("positive.manifest", {"syslog_format": "private-value"}, "manifest"),
        ("positive.manifest", {"syslog_timezone": "private-value"}, "manifest"),
        ("positive.manifest", {"params": {}}, "plan"),
        ("positive.manifest", {"status": "running"}, "manifest"),
        ("positive.manifest", {"transport": "file"}, "manifest"),
        ("positive.manifest", {"speed": 2}, "manifest"),
        ("positive.manifest", {"seed": 12}, "manifest"),
    ],
)
def test_reject_bad_inputs_before_offering_times(pair, name, changes, stage):
    from tools.rep001_windows import plan_window

    change(pair / f"{name}.json", **changes)
    result = plan_window(pair, "positive", NOW)
    assert result == dict(
        status="inconclusive", stage=stage, detection="not_run", control="positive"
    )


@pytest.mark.parametrize("end", [NOW - 4000, NOW + 1])
def test_implausible_end_cannot_suggest_a_window(pair, end):
    from tools.rep001_windows import plan_window

    stamp = datetime.fromtimestamp(end, UTC).isoformat()
    change(pair / "positive.manifest.json", ended_at=stamp, updated_at=stamp)
    result = plan_window(pair, "positive", NOW)
    assert result["status"] == "inconclusive" and "latest_query_start" not in result


@pytest.mark.parametrize("contents", [None, b'{"private-key":1,"private-key":2}', b"invalid"])
def test_unreadable_or_duplicate_input_stays_private(tmp_path, contents, monkeypatch, capsys):
    from tools import rep001_windows as windows

    if contents:
        (tmp_path / "scope.json").write_bytes(contents)
    monkeypatch.setattr(sys, "argv", ["rep001_windows", str(tmp_path), "negative"])
    assert windows.main() == 2
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out) == dict(
        status="inconclusive", stage="inputs", detection="not_run", control="negative"
    )


def test_duplicate_settle_time_cannot_shorten_window(pair):
    from tools.rep001_windows import plan_window

    path = pair / "scope.json"
    path.write_text('{"settle_seconds": 500, ' + path.read_text()[1:])
    assert plan_window(pair, "negative", NOW)["stage"] == "inputs"


def test_window_matches_the_paired_review_deadline(pair):
    from tools.rep001_pilot import review
    from tools.rep001_windows import plan_window

    original = review(pair, NOW)
    for control in ("positive", "negative"):
        window = plan_window(pair, control, NOW)
        assert window["earliest_observed_through"] == original[control]["deadline"]
        assert original[control]["query_start"] <= window["latest_query_start"]
