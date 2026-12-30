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
"""A read-only checklist must separate missing private inputs from detector results."""

import json
import sys
from pathlib import Path

import pytest

from tests.test_rep001_pilot import make_pair

FILES = [
    "scope.json",
    "positive.manifest.json",
    "positive.json",
    "negative.manifest.json",
    "negative.json",
]
CURRENT = "--current-scope"


def run(root, monkeypatch, capsys, *opts, code=2):
    from tools import pilot_inventory

    monkeypatch.setattr(sys, "argv", ["inventory", str(root), *map(str, opts)])
    capsys.readouterr()
    assert pilot_inventory.main() == code
    out = capsys.readouterr()
    assert not out.err and not any(
        s in out.out
        for s in ("RUN-", "private", "fixture", str(root), "sha256", "10.20.", "203.0.113.")
    )
    data = json.loads(out.out)
    assert data["detection"] == data["delivery"] == "not_run"
    assert data["status"] == ("ready_for_review" if not code else "inconclusive")
    return data


@pytest.fixture
def pair(tmp_path):
    return make_pair(tmp_path)


def edit(path, **changes):
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **changes}))


def test_no_directory_lists_all_five_missing_files_without_creating_it(
    tmp_path, monkeypatch, capsys
):
    root = tmp_path / "private"
    data = run(root, monkeypatch, capsys)
    assert data["files"] == dict.fromkeys(FILES, "missing")
    assert data["outstanding"] == FILES and data["ready"] == 0
    assert not root.exists()


def test_all_files_checked_even_with_independent_faults(pair, monkeypatch, capsys):
    (pair / "positive.json").rename(pair / "private")
    edit(pair / "negative.json", complete=False)
    edit(pair / "positive.manifest.json", status="stopped")
    (pair / "negative.manifest.json").write_text('{"private":true}')
    data = run(pair, monkeypatch, capsys)
    assert data["files"] == dict(
        zip(FILES, ["ready", "incomplete", "missing", "invalid", "incomplete"], strict=True)
    )
    assert data["outstanding"] == FILES[1:] and data["ready"] == 1


@pytest.mark.parametrize("name", FILES)
def test_duplicate_key_is_invalid_in_every_input(pair, name, monkeypatch, capsys):
    path = pair / name
    path.write_text('{"private":1,"private":1,' + path.read_text()[1:])
    assert run(pair, monkeypatch, capsys)["files"][name] == "invalid"


@pytest.mark.parametrize("fault", ["scope", "same", "precondition", "missing"])
def test_scope_block_lists_missing_files_without_reading_exports(pair, monkeypatch, capsys, fault):
    current = pair / "private-approval.json"
    original = pair / "scope.json"
    if fault == "same":
        current.hardlink_to(original)
    elif fault == "precondition":
        edit(original, clocks_checked=False)
        current.write_bytes(original.read_bytes())
    elif fault == "scope":
        current.write_bytes(original.read_bytes())
        edit(current, owner="private-change")
    (pair / "negative.json").rename(pair / "withheld")
    original_read = Path.read_bytes

    def guard(path):
        assert path in (original, current)
        return original_read(path)

    monkeypatch.setattr(Path, "read_bytes", guard)
    data = run(pair, monkeypatch, capsys, CURRENT, current)
    assert data["files"]["negative.json"] == "missing"
    assert data["files"]["positive.json"] == "unchecked"
    assert (
        data["files"]["current_scope"]
        == {
            "scope": "mismatch",
            "same": "same_file",
            "missing": "missing",
            "precondition": "incomplete",
        }[fault]
    )


@pytest.mark.parametrize(
    "file,changes",
    [
        ("positive.manifest.json", {"controls": "negative"}),
        ("positive.json", {"run_id": "private"}),
        ("negative.json", {"revision": None}),
    ],
)
def test_mismatches_are_attributed_to_the_affected_input(pair, monkeypatch, capsys, file, changes):
    if "revision" in changes:
        changes = dict(
            revision=dict(json.loads((pair / file).read_bytes())["revision"], rule_id="private")
        )
    edit(pair / file, **changes)
    data = run(pair, monkeypatch, capsys)
    assert data["files"][file] == "mismatch"


def test_missing_alert_is_for_the_reviewer_to_score(pair, monkeypatch, capsys):
    edit(pair / "positive.json", alerts=[])
    current = pair / "private-approval"
    current.write_bytes((pair / "scope.json").read_bytes())
    prior = {f: f.read_bytes() for f in pair.iterdir() if f.is_file()}
    for extra in ([], [CURRENT, current]):
        data = run(pair, monkeypatch, capsys, *extra, code=0)
        assert data["ready"] == len(data["files"]) == (6 if extra else 5)
        assert not data["outstanding"] and "verdict" not in data
    assert prior == {f: f.read_bytes() for f in pair.iterdir() if f.is_file()}


def test_repeated_current_scope_cannot_read_inputs(pair, monkeypatch, capsys):
    monkeypatch.setattr(Path, "read_bytes", lambda *_: pytest.fail("opened evidence"))
    data = run(pair, monkeypatch, capsys, CURRENT, "private", CURRENT, "other")
    assert data["stage"] == "options" and "files" not in data


def test_directory_in_place_of_export_is_unreadable(pair, monkeypatch, capsys):
    path = pair / "positive.json"
    path.rename(pair / "private")
    path.mkdir()
    assert run(pair, monkeypatch, capsys)["files"][path.name] == "unreadable"
