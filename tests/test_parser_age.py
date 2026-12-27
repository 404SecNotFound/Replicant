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
"""Current parser credit depends on the pack and each saved export."""

import hashlib
import json
import sys
from datetime import datetime

import pytest

from tests.test_parser_check import fixture as fixture
from tools import parser_check
from tools.coverage_snapshot import DAY


@pytest.fixture
def review(fixture, monkeypatch, capsys):
    pack, data = fixture
    path = pack / "manifest.json"
    manifest = json.loads(path.read_bytes())
    end = int(datetime.fromisoformat(manifest["ended_at"]).timestamp())
    before = pack.parent / "before.json"
    after = pack.parent / "after.json"
    before.write_text(json.dumps(data))
    after.write_text(json.dumps(dict(data, parser_revision="v2")))

    def call(*options, age=0, mode="local", broken=False, clock=None):
        if clock:
            path.write_text(json.dumps(dict(manifest, **clock)))
            recipe = json.loads((pack / "replay.json").read_bytes())
            recipe["artifact_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
            (pack / "replay.json").write_text(json.dumps(recipe))
        if broken:
            after.write_text(
                json.dumps(dict(data, parser_revision="v2", events=data["events"][:1]))
            )
        source = {
            "local": ["--local"],
            "one": ["--export", after],
            "both": ["--compare", before, after],
        }[mode]
        monkeypatch.setattr("time.time", lambda: end + age)
        monkeypatch.setattr(
            sys, "argv", ["parser_check", str(pack), *map(str, source + list(options))]
        )
        capsys.readouterr()
        code = parser_check.main()
        io = capsys.readouterr()
        assert not io.err and not any(
            s in io.out for s in (str(pack), "adoe", "10.20.", "private-value")
        )
        report = json.loads(io.out)
        assert report["detection"] == "not_run"
        return code, report

    return end, call


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_plan_completion_controls_local_replay(review, offset):
    end, call = review
    code, report = call("--max-days", 2, age=2 * DAY + offset)
    assert code == (2 if offset > 0 else 0)
    assert report["age"]["inputs"]["plan"]["observed_at"] == end
    assert report["age"]["expires_at"] == end + 2 * DAY + 1
    assert report["age"]["expires_first"] == ["plan"]
    assert report["measured_verdict"] == "pass" and report["matched"] == 2
    assert report["verdict"] == ("inconclusive" if offset > 0 else "pass")


def test_expired_baseline_blocks_current_comparison_and_preserves_faults(review):
    end, call = review
    options = ("--max-days", 1, "--observed-at", end, "--observed-at", end + DAY)
    code, report = call(*options, age=DAY + 1, mode="both")
    assert code == 2 and report["age"]["status"] == "stale"
    assert report["age"]["expires_first"] == ["plan", "baseline"]
    assert report["age"]["inputs"]["candidate"]["status"] == "current"
    assert report["candidate"]["verdict"] == "pass"
    code, report = call(*options, age=DAY + 1, mode="both", broken=True)
    assert code == 1 and report["verdict"] == report["measured_verdict"] == "fail"
    assert report["regression"] and report["changes"]["newly_broken"]


def test_single_export_has_its_own_clock(review):
    end, call = review
    code, report = call("--max-days", 1, "--observed-at", end + 1, mode="one", age=DAY)
    assert code == 0 and report["age"]["inputs"]["export"]["expires_at"] == end + DAY + 2
    assert report["age"]["expires_at"] == end + DAY + 1
    code, report = call("--max-days", 1, "--observed-at", end - 1, mode="one", age=DAY)
    assert code == 2 and report["age"]["expires_first"] == ["export"]
    assert report["age"]["inputs"]["plan"]["status"] == "current"


@pytest.mark.parametrize(
    "mode,options",
    [
        ("local", ["--max-days", 0]),
        ("local", ["--max-days", 2, "--max-days", 3]),
        ("local", ["--observed-at", 1, "--max-days", 1]),
        ("one", ["--max-days", 1]),
        ("one", ["--observed-at", 1]),
        ("one", ["--max-days", 1, "--observed-at", 0]),
        ("one", ["--max-days", 1, "--observed-at", 1, "--observed-at", 2]),
        ("both", ["--max-days", 1, "--observed-at", 1]),
        ("both", ["--max-days", 1, "--observed-at", 1, "--observed-at", 9999999999]),
        ("one", ["--export", "private-value"]),
    ],
)
def test_missing_invalid_or_repeated_options_have_no_score(review, mode, options):
    _, call = review
    code, report = call(*options, mode=mode)
    assert code == 2 and report["verdict"] == "inconclusive"
    assert "matched" not in report and "candidate" not in report and "age" not in report


@pytest.mark.parametrize(
    "clock",
    [
        {"ended_at": "2025-01-01T00:00:00"},
        {"started_at": "2099-01-01T00:00:00+00:00"},
        {"ended_at": "2099-01-01T00:00:00+00:00"},
    ],
)
def test_invalid_rehashed_manifest_clock_withholds_review(review, clock):
    _, call = review
    code, report = call("--max-days", 1, clock=clock)
    assert code == 2 and "matched" not in report


def test_unaged_report_shape_is_preserved(review):
    _, call = review
    code, report = call(age=200 * DAY)
    assert code == 0 and "age" not in report and "measured_verdict" not in report
