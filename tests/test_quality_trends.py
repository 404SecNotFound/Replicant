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
"""Compare dated observations of the synthetic REP-001 medium benchmark."""

import json
import sys

import pytest

from tools import specificity


@pytest.fixture(scope="module")
def history(tmp_path_factory):
    root = tmp_path_factory.mktemp("trends")
    data, truth, expected = specificity._fixture(1337)
    (root / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(root, data, truth, expected)
    return root


def run(monkeypatch, capsys, *paths, times=None, seed=1337):
    from tools.quality_trends import main

    args = ["quality_trends", "--seed", str(seed)]
    for i, path in enumerate(paths):
        args.extend(["--point", str(times[i] if times else 1700000000 + i), str(path)])
    monkeypatch.setattr(sys, "argv", args)
    code = main()
    output = capsys.readouterr()
    assert not output.err
    assert not any(x in output.out for x in ("10.20.", "203.0.113.", "private-value", "fixture-0"))
    data = json.loads(output.out)
    assert data["detection"] == "not_run"
    return code, data


def test_regression_and_recovery_keep_the_original_denominator(history, monkeypatch, capsys):
    code, data = run(
        monkeypatch,
        capsys,
        *(history / (name + ".json") for name in ("reference", "missed", "noisy", "unchanged")),
    )
    assert code == 0 and data["verdict"] == "no_regression"
    assert data["positive_cases"] == 12 and data["benign_entities"] == 18
    a, b, c, d = data["points"]
    assert a["vs_previous"] is None and a["vs_first"] is None
    assert b["vs_previous"]["new_misses"] == 6
    assert b["missed_positives"] == 6 and b["recall"] == 0.5
    assert c["vs_previous"]["recovered"] == c["vs_previous"]["noisier_entities"] == 6
    assert c["false_alerts"] == 12 and c["false_alerts_by_role"]["below_minimum"] == 6
    assert d["vs_previous"]["quieter_entities"] == 6
    assert d["vs_first"]["verdict"] == d["vs_previous"]["verdict"] == "no_regression"
    assert d["delay_seconds"]["n"] == 12
    assert len({row["export_sha256"] for row in data["points"]}) == 4


def test_unresolved_loss_survives_flat_followup(history, tmp_path, monkeypatch, capsys):
    old = history / "missed.json"
    repeat = tmp_path / "repeat.json"
    repeat.write_text(json.dumps(dict(json.loads(old.read_bytes()), rule_revision="repeat")))
    code, data = run(monkeypatch, capsys, history / "reference.json", old, repeat)
    latest = data["points"][-1]
    assert code == 1 and latest["vs_previous"]["verdict"] == "no_regression"
    assert latest["vs_first"]["new_misses"] == 6


def test_flat_totals_cannot_hide_a_transfer(history, tmp_path, monkeypatch, capsys):
    original = json.loads((history / "reference.json").read_bytes())
    paths = []
    truth = specificity.dataset(1337)[1]
    for i in (0, 1):
        data = dict(original, rule_revision=str(i))
        positives = [
            a
            for a in original["alerts"]
            if a["src"] in {c["src"] for c in truth["cases"] if c["positive"]}
        ]
        data["alerts"] = [a for a in original["alerts"] if a != positives[i]]
        paths.append(tmp_path / str(i))
        paths[-1].write_text(json.dumps(data))
    code, report = run(monkeypatch, capsys, *paths)
    before, after = report["points"]
    assert code == 1 and before["missed_positives"] == after["missed_positives"] == 1
    assert after["vs_previous"]["new_misses"] == after["vs_previous"]["recovered"] == 1


@pytest.mark.parametrize(
    "fault",
    [
        "one",
        "future",
        "zero",
        "unordered",
        "tie",
        "repeat",
        "seed",
        "incomplete",
        "ambiguous",
        "unreadable",
        "parser",
        "rule",
        "window",
        "count",
        "row",
    ],
)
def test_no_series_from_incompatible_points(history, tmp_path, monkeypatch, capsys, fault):
    first = history / "reference.json"
    last = history / "unchanged.json"
    mid = tmp_path / "private-value"
    data = json.loads((history / "missed.json").read_bytes())
    options = {}
    if fault in ("future", "zero", "unordered", "tie"):
        options["times"] = {
            "future": [1, 2, 9999999999],
            "zero": [0, 1, 2],
            "unordered": [2, 1, 3],
            "tie": [1, 1, 2],
        }[fault]
    elif fault == "seed":
        options["seed"] = 7
    elif fault == "repeat":
        last = first
    elif fault == "incomplete":
        data["complete"] = False
    elif fault in ("parser", "rule"):
        data["parser_revision" if fault == "parser" else "rule"] = "private-value"
    elif fault == "window":
        data["observed_from"] -= 1
    elif fault == "count":
        del data["events"]
    elif fault == "row":
        data["events"].pop()
    if fault != "unreadable":
        raw = json.dumps(data)
        mid.write_text('{"alerts":[],' + raw[1:] if fault == "ambiguous" else raw)
    paths = [first] if fault == "one" else [first, mid, last]
    code, result = run(monkeypatch, capsys, *paths, **options)
    assert code == 2 and result["verdict"] == "inconclusive" and "points" not in result
