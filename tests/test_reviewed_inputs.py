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
"""The offline gates must grade exactly the reviewed bytes and reject conflicting paths."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

from tests import test_scenario_gate, test_schema_drift, test_signal_gate
from tools import scenario_gate, schema_drift, signal_gate

scenario = test_scenario_gate.subset
layouts = test_schema_drift.subset
signals = test_signal_gate.subset
PIN = "--expect-sha256"


@pytest.fixture(params=[scenario_gate, signal_gate, schema_drift])
def gate(request, tmp_path):
    module = request.param
    if module is schema_drift:
        data = request.getfixturevalue("layouts").capture().model_dump()
        flag = "--baseline"
    else:
        data = request.getfixturevalue("scenario" if module is scenario_gate else "signals")
        flag = "--policy"
    path = tmp_path / "private-reviewed.json"
    path.write_text(json.dumps(data))
    return module, flag, path


@pytest.fixture
def run(monkeypatch, capsys):
    def invoke(module, *options):
        monkeypatch.setattr(sys, "argv", ["gate", *map(str, options)])
        code = module.main()
        out = capsys.readouterr()
        assert not out.err and "private-" not in out.out
        data = json.loads(out.out)
        assert data["delivery"] == data["detection"] == "not_run"
        assert code == {"match": 0, "drift": 1, "inconclusive": 2}[data["verdict"]]
        return code, data

    return invoke


@pytest.mark.parametrize("same", [True, False])
def test_repeated_input_never_selects_the_last_path(gate, run, same, monkeypatch):
    module, flag, path = gate
    monkeypatch.setattr(module, "load_catalog", lambda *_: pytest.fail("started review"))
    code, data = run(module, flag, path if same else "private-old.json", flag, path)
    assert code == 2 and "differences" not in data


def test_digest_matches_exact_bytes_and_reads_once(gate, run, monkeypatch):
    module, flag, path = gate
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    read = Path.read_bytes
    seen = []

    def observe(p):
        if p == path:
            seen.append(p)
        return read(p)

    monkeypatch.setattr(Path, "read_bytes", observe)
    code, data = run(module, flag, path, PIN, digest.upper())
    key = "baseline_sha256" if module is schema_drift else "policy_sha256"
    assert code == 0 and data[key] == digest and seen == [path]


@pytest.mark.parametrize("error", ["digest", "repeat", "empty", "length", "nonhex"])
def test_mismatched_or_ambiguous_pin_cannot_start_a_review(gate, run, monkeypatch, error):
    module, flag, path = gate
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.write_bytes(path.read_bytes() + b"\n")
    options = {
        "digest": [digest],
        "repeat": [digest, PIN, digest],
        "empty": [""],
        "length": [digest[:-1]],
        "nonhex": ["private-" + "0" * 56],
    }
    monkeypatch.setattr(module, "load_catalog", lambda *_: pytest.fail("started review"))
    code, data = run(module, flag, path, PIN, *options[error])
    assert code == 2 and "differences" not in data
    if error == "digest":
        assert "digest" in data["reason"].lower()


def test_repeated_output_creates_neither_file(layouts, run, tmp_path):
    source, first, second = [tmp_path / name for name in ("base", "private-a", "private-b")]
    source.write_text(layouts.capture().model_dump_json())
    code, _ = run(
        layouts, "--baseline", source, "--write-candidate", first, "--write-candidate", second
    )
    assert code == 2 and not first.exists() and not second.exists()


def test_candidate_hash_follows_written_bytes_even_on_drift(layouts, run, tmp_path):
    source, candidate = tmp_path / "base", tmp_path / "private-copy"
    data = layouts.capture().model_dump()
    group = data["layouts"][0]["groups"]
    group[next(iter(group))] += 1
    source.write_text(json.dumps(data))
    code, report = run(layouts, "--baseline", source, "--write-candidate", candidate)
    assert (
        code == 1 and report["baseline_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    )
    assert report["candidate_sha256"] == hashlib.sha256(candidate.read_bytes()).hexdigest()
    assert run(layouts, "--baseline", candidate, PIN, report["candidate_sha256"])[0] == 0


def test_wrong_pin_never_writes_candidate(layouts, run, tmp_path):
    candidate = tmp_path / "private-copy"
    code, _ = run(layouts, PIN, "0" * 64, "--write-candidate", candidate)
    assert code == 2 and not candidate.exists()
