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
"""Guard private paired results against an independently supplied current scope."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

from tests.test_rep001_pilot import NOW, make_pair
from tools import rep001_pilot as pilot


@pytest.fixture
def check(tmp_path, monkeypatch, capsys):
    root = tmp_path / "pair"
    root.mkdir()
    make_pair(root)
    # Discard dry-render warnings from setup before checking the reviewer CLI.
    capsys.readouterr()
    recorded = root / "scope.json"
    current = tmp_path / "private-current.json"
    current.write_text(json.dumps(json.loads(recorded.read_bytes()), indent=2))

    def invoke(*options, path=current, expected=2):
        args = ["pilot", str(root)]
        if path is not None:
            args.extend(["--current-scope", str(path)])
        monkeypatch.setattr(pilot.time, "time", lambda: NOW)
        monkeypatch.setattr(sys, "argv", [*args, *options])
        assert pilot.main() == expected
        out = capsys.readouterr()
        assert not out.err and "private-" not in out.out
        return json.loads(out.out)

    return invoke, current, recorded


def test_equal_scope_by_value_passes_and_records_independent_digest(check):
    run, current, recorded = check
    prior = run(path=None, expected=0)
    assert "current_scope_sha256" not in prior
    result = run(expected=0)
    assert result.pop("current_scope_sha256") == hashlib.sha256(current.read_bytes()).hexdigest()
    assert result == prior
    assert result["input_sha256"]["scope.json"] != hashlib.sha256(current.read_bytes()).hexdigest()
    assert run("--max-days", "1", "--actions-only", expected=0)["actions"] == []
    assert run("--max-delay-seconds", "2", expected=1)["measured_verdict"] == "pass"


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "settle_seconds",
        "clocks_checked",
        "state_isolated",
        "revision.lab",
        "revision.parser",
        "revision.parser_revision",
        "revision.rule_id",
        "revision.rule_revision",
    ],
)
def test_reject_change_before_opening_manifests_or_exports(check, field, monkeypatch):
    run, current, recorded = check
    data = json.loads(current.read_bytes())
    target = data["revision"] if field.startswith("revision.") else data
    key = field.split(".")[-1]
    target[key] = {"settle_seconds": 60, "clocks_checked": False, "state_isolated": False}.get(
        key, "private-changed"
    )
    current.write_text(json.dumps(data))
    original = Path.read_bytes

    def read(path):
        assert path in (current, recorded)
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", read)
    result = run()
    assert result["verdict"] == "inconclusive" and result["stage"] == "current_scope"
    assert result["issues"] == [field] and "positive" not in result and "owner" not in result
    [action] = run("--max-days", "1", "--actions-only")["actions"]
    assert action["priority"] == 1 and action["code"] == "current_scope"
    assert action["issues"] == [field]


@pytest.mark.parametrize(
    "variant", ["same", "symlink", "hardlink", "missing", "invalid", "duplicate", "extra"]
)
def test_current_scope_requires_an_independent_well_formed_record(check, variant):
    run, current, recorded = check
    path = current.with_name("private-scope.json")
    if variant == "same":
        path = recorded
    if variant == "symlink":
        path.symlink_to(recorded)
    if variant == "hardlink":
        path.hardlink_to(recorded)
    if variant == "invalid":
        path.write_text("private-content")
    if variant in ("duplicate", "extra"):
        field = "owner" if variant == "duplicate" else "private-key"
        path.write_text('{"' + field + '":"private-value",' + current.read_text()[1:])
    result = run(path=path)
    assert result["verdict"] == "inconclusive" and result["stage"] == "current_scope"
    assert "positive" not in result and "current_scope_sha256" not in result
    assert run("--actions-only", path=path)["actions"][0]["code"] == "current_scope"


def test_duplicate_scope_flag_stops_before_reading_private_evidence(check, monkeypatch):
    run, current, _ = check
    monkeypatch.setattr(Path, "read_bytes", lambda *_: pytest.fail("opened evidence"))
    assert run("--current-scope", str(current))["stage"] == "limits"


def test_matching_current_scope_cannot_bypass_preconditions(check):
    run, current, recorded = check
    data = json.loads(recorded.read_bytes())
    data["state_isolated"] = False
    for path in (current, recorded):
        path.write_text(json.dumps(data))
    assert run()["stage"] == "preconditions"
