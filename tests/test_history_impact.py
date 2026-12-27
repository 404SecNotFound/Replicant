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
"""Compare identical rule revisions on two histories without mixing evidence."""

import json
import sys

import pytest

from tools import cadence_trial
from tools import specificity as sp


@pytest.fixture(scope="module")
def trials(tmp_path_factory):
    root = tmp_path_factory.mktemp("private-history")
    for name in ("standard", "ongoing"):
        cadence_trial.trial(root / name, 1337, ongoing=name == "ongoing")
    return root


@pytest.fixture
def run(tmp_path, trials, monkeypatch, capsys):
    def invoke(kind="primary", *, seed=1337, edit=None, reverse=False):
        from tools import history_impact

        files = []
        for side in ("standard", "ongoing"):
            data = json.loads((trials / side / (kind + ".json")).read_bytes())
            if edit:
                edit(side, data)
            path = tmp_path / ("private-" + side + ".json")
            path.write_text(json.dumps(data))
            files.append(str(path))
        if reverse:
            files.reverse()
        monkeypatch.setattr(sys, "argv", ["impact", *files, "--seed", str(seed)])
        status = history_impact.main()
        out = capsys.readouterr()
        assert not out.err and "private-" not in out.out and "trial-primary" not in out.out
        return status, json.loads(out.out)

    return invoke


def test_primary_loses_six_ongoing_positives_despite_same_benign_count(run):
    code, report = run()
    assert code == 1 and report["verdict"] == "fail" and report["detection"] == "not_run"
    assert report["lost"] == 6 and report["recovered"] == report["missed_both"] == 0
    assert report["standard"]["false_alerts"] == report["ongoing"]["false_alerts"] == 0
    assert report["standard"]["misses"] == 0 and report["ongoing"]["misses"] == 6
    assert len(report["changes"]) == 6
    assert all(c["role"] == "ongoing" and c["issues"] == ["lost"] for c in report["changes"])
    assert len({c["case"] for c in report["changes"]}) == 6


def test_unchanged_reference_passes_with_visible_benign_noise(run):
    code, report = run("reference", edit=lambda side, data: data["events"].reverse())
    assert code == 0 and report["verdict"] == "pass" and report["changes"] == []
    for name in ["standard", "ongoing"]:
        assert report[name]["false_alerts"] == 6 and report[name]["misses"] == 0
        assert len(report[name]["export_sha256"]) == 64
    assert report["standard"]["telemetry_sha256"] != report["ongoing"]["telemetry_sha256"]


def test_persistent_misses_and_recoveries_are_distinct(run):
    def edit(side, data):
        if side == "standard":
            data["alerts"] = []

    code, report = run(edit=edit)
    assert code == 1 and report["lost"] == 0 and report["missed_both"] == report["recovered"] == 6
    assert report["standard"]["misses"] == 12


def test_timing_repeats_and_benign_regressions_are_per_entity(run, trials):
    truth = json.loads((trials / "ongoing/truth.json").read_bytes())
    positive = {c["src"] for c in truth["cases"] if c["positive"]}

    def edit(side, data):
        a = next(a for a in data["alerts"] if a["src"] == min(positive))
        b = next(a for a in data["alerts"] if a["src"] not in positive)
        if side == "standard":
            a["fired_at"] -= 1
            data["alerts"].remove(b)
        else:
            data["alerts"].append(dict(a, alert_id="private-repeat"))

    code, report = run("reference", edit=edit)
    assert code == 1
    assert sorted(c["issues"] for c in report["changes"]) == [
        ["delay", "repeats"],
        ["more_false_alerts"],
    ]


@pytest.mark.parametrize(
    "fault",
    [
        "reverse",
        "seed",
        "missing",
        "duplicate",
        "rule",
        "rule_revision",
        "parser_revision",
        "window",
        "digest",
        "partial",
        "alert",
    ],
)
def test_inputs_must_match_both_fixtures_and_share_identity(run, fault):
    def edit(side, data):
        if side == "standard":
            return
        if fault in ("rule", "rule_revision", "parser_revision"):
            data[fault] = "private-other"
        if fault == "missing":
            data.pop("events")
        if fault == "duplicate":
            data["events"][0] = data["events"][1]
        if fault == "window":
            data["observed_from"] -= 1
        if fault == "digest":
            data["telemetry_sha256"] = "f" * 64
        if fault == "partial":
            data["complete"] = False
        if fault == "alert":
            data["alerts"][0]["fired_at"] = sp.START

    code, report = run(edit=edit, seed=42 if fault == "seed" else 1337, reverse=fault == "reverse")
    assert code == 2 and report["verdict"] == "inconclusive"
    assert "changes" not in report and "standard" not in report and "lost" not in report
