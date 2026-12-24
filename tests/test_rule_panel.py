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
"""Cross-fixture comparisons must hold separately for every disjoint set of plans."""

import json
import sys

import pytest

from tools import specificity as sp


@pytest.fixture(scope="module")
def samples():
    results = {}
    for seed in (1337, 1343, 2051):
        data, truth, _ = sp._fixture(seed)
        baseline = sp.reference(data)
        # Construct a known scoring outcome, never a proposed rule.
        positives = {c["src"] for c in truth["cases"] if c["positive"]}
        candidate = baseline.model_copy(
            update=dict(
                rule_revision="second", alerts=[a for a in baseline.alerts if a.src in positives]
            )
        )
        results[seed] = (baseline, candidate)
    return results


@pytest.fixture
def pairs(tmp_path, samples):
    paths = {}
    for seed, (before, after) in samples.items():
        files = [tmp_path / f"{seed}-private-{label}.json" for label in ("old", "new")]
        for path, export in zip(files, (before, after), strict=True):
            path.write_text(export.model_dump_json())
        paths[seed] = files
    return paths


def change(path, **updates):
    data = json.loads(path.read_bytes())
    path.write_text(json.dumps({**data, **updates}))


@pytest.fixture
def run(pairs, monkeypatch, capsys):
    def invoke(*options, seeds=(1337, 1343)):
        from tools import rule_panel

        args = ["panel", *options]
        for seed in seeds:
            args.extend(["--pair", str(seed), *map(str, pairs.get(seed, pairs[1337]))])
        monkeypatch.setattr(sys, "argv", args)
        code = rule_panel.main()
        output = capsys.readouterr()
        assert not output.err and "private-" not in output.out
        return code, json.loads(output.out)

    return invoke


def test_every_sample_must_meet_the_requested_reduction(run):
    code, report = run(
        "--min-fewer-false-alerts", "6", "--max-false-alerts", "0", seeds=(1337, 1343, 2051)
    )
    assert code == 0 and report["verdict"] == "pass" and report["detection"] == "not_run"
    assert report["totals"] == dict(
        positive_cases=36, missed_positives=0, baseline_false_alerts=18, candidate_false_alerts=0
    )
    assert [row["seed"] for row in report["samples"]] == [1337, 1343, 2051]
    for row in report["samples"]:
        assert row["fewer_false_alerts"] == 6 and row["verdict"] == "pass"
        assert len(row["export_sha256"]["candidate"]) == 64


def test_gain_on_one_seed_cannot_cover_flat_noise_on_another(run, pairs, samples):
    change(pairs[1343][1], alerts=samples[1343][0].model_dump()["alerts"])
    code, report = run("--min-fewer-false-alerts", "3")
    assert code == 1 and report["verdict"] == "fail"
    assert [s["fewer_false_alerts"] for s in report["samples"]] == [6, 0]
    assert report["samples"][1]["failed"] == ["reduction"]
    assert run()[0] == 0
    assert run("--max-false-alerts", "5")[0] == 1


@pytest.mark.parametrize("defect", ["miss", "delay", "repeat", "swap"])
def test_positive_regression_or_new_benign_alert_blocks_improvement(run, pairs, samples, defect):
    baseline, candidate = samples[1343]
    alerts = candidate.model_dump()["alerts"]
    if defect == "miss":
        alerts.pop()
    elif defect == "delay":
        old = baseline.model_dump()["alerts"]
        for alert in old:
            alert["fired_at"] -= 1
        change(pairs[1343][0], alerts=old)
    elif defect == "repeat":
        alerts.append(dict(alerts[0], alert_id="repeat"))
    else:
        _, truth = sp.dataset(1343)
        case = next(c for c in truth["cases"] if c["role"] == "workstation")
        alerts.append(
            dict(
                alert_id="other", fired_at=sp.END - 1, **{k: case[k] for k in ("src", "dst", "dpt")}
            )
        )
    change(pairs[1343][1], alerts=alerts)
    code, report = run("--min-fewer-false-alerts", "1")
    assert code == 1 and report["samples"][1]["verdict"] == "fail"
    assert "regression" in report["samples"][1]["failed"]


def test_identical_misses_fail_even_without_any_new_regression(run, pairs):
    for path in pairs[1343]:
        change(path, alerts=[])
    code, report = run()
    assert code == 1 and report["totals"]["missed_positives"] == 12


@pytest.mark.parametrize(
    "defect",
    [
        "rule",
        "rule_revision",
        "parser_revision",
        "window",
        "missing",
        "duplicate",
        "events",
        "wrong_fixture",
        "partial",
    ],
)
def test_invalid_sample_withholds_totals_and_private_fields(run, pairs, defect):
    before, after = pairs[1343]
    if defect in {"rule", "parser_revision"}:
        for path in (before, after):
            change(path, **{defect: "private-changed"})
    elif defect == "rule_revision":
        change(after, rule_revision="private-revision")
    elif defect == "window":
        for path in (before, after):
            change(path, observed_through=sp.END + 1)
    elif defect == "events":
        change(after, events=[])
    elif defect == "missing":
        after.rename(after.with_suffix(".missing"))
    elif defect == "duplicate":
        after.write_text('{"rule":"private-value",' + after.read_text()[1:])
    elif defect == "partial":
        change(after, complete=False)
    else:
        after.write_bytes(pairs[1337][1].read_bytes())
    code, report = run()
    assert code == 2 and report["verdict"] == "inconclusive" and "totals" not in report
    assert report["seed"] == 1343


@pytest.mark.parametrize(
    "seeds", [(1337,), (1337, 1337), (1337, 1342), (1342, 1337), (-1, 1343), (1337, 2**32)]
)
def test_require_disjoint_underlying_plan_seeds_before_reading(run, seeds, monkeypatch):
    monkeypatch.setattr(sp, "_read_export", lambda *_: pytest.fail("read export"))
    code, report = run(seeds=seeds)
    assert code == 2 and "samples" not in report


@pytest.mark.parametrize("flag", ["--max-false-alerts", "--min-fewer-false-alerts"])
def test_ambiguous_or_negative_limits_never_pass(run, flag):
    assert run(flag, "-1")[0] == 2
    assert run(flag, "1", flag, "0")[0] == 2
