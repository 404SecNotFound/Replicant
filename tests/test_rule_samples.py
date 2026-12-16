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
"""Multiple plans must exercise actual distinctions without hiding untested seeds."""

import re
from pathlib import Path

import pytest
import yaml

from replicant.core.orchestrator import Orchestrator
from tests.test_rule_report import run

SRC = "traffic:forward/src"
DELETE = "event:system@Delete/FTNTFGTcfgpath"


def test_keep_each_sample_and_count_distinct_keys(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-001", SRC, "--seed", "42", "--seed", "7")
    assert data["events"] == 292
    assert [s["seed"] for s in data["samples"]] == [1337, 42, 7]
    assert len({s["plan_sha256"] for s in data["samples"]}) == 3
    for profile in data["profiles"].values():
        row = profile["fields"][SRC]
        assert row["logical_groups"] == row["native_groups"] == 3
        assert row["matched"] == row["rows"] == 292
        assert row["single_group_seeds"] == [1337, 42, 7]
        assert row["verdict"] == "direct"


def test_minimum_is_distinct_groups_not_sum(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-001", SRC, "--seed", "442", "--min-groups", "2", code=2)
    row = data["profiles"]["fortigate"]["fields"][SRC]
    assert row["verdict"] == "inconclusive" and row["logical_groups"] == 1
    assert "2" in row["next_step"]
    run(monkeypatch, capsys, "REP-001", SRC, "--min-groups", "2", code=2)
    run(monkeypatch, capsys, "REP-001", SRC, "--seed", "42", "--min-groups", "2")


def test_missing_required_action_is_not_covered_by_another_seed(monkeypatch, capsys):
    args = ("REP-028", DELETE, "--vendor", "fortigate", "--seed", "42")
    report = run(monkeypatch, capsys, *args, code=2)
    row = report["profiles"]["fortigate"]["fields"][DELETE]
    assert row["rows"] == 1 and row["untested_seeds"] == [42]
    assert row["verdict"] == "inconclusive" and report["samples"][0]["verdict"] == "adapt"
    md = run(monkeypatch, capsys, *args, code=2, markdown=True)
    assert "inconclusive" in md and "42" in md and "untested" in md.lower()
    for sample in report["samples"]:
        assert sample["plan_sha256"] in md


def test_optional_keys_never_make_a_required_sample_fail(monkeypatch, capsys):
    fields = run(
        monkeypatch,
        capsys,
        "REP-028",
        "event:system/act",
        "--optional",
        DELETE,
        "--vendor",
        "fortigate",
        "--seed",
        "42",
        "--min-groups",
        "2",
    )["profiles"]["fortigate"]["fields"]
    assert fields[DELETE]["verdict"] == "inconclusive"
    assert fields[DELETE]["untested_seeds"] == [42]
    assert fields["event:system/act"]["logical_groups"] == 4


@pytest.mark.parametrize("options", [("--seed", "1337"), ("--min-groups", "0"), ("--seed", "-1")])
def test_duplicate_or_invalid_samples_withhold_advice(monkeypatch, capsys, options):
    report = run(monkeypatch, capsys, "REP-001", SRC, *options, code=2)
    assert "profiles" not in report


def test_cross_sample_collapse_is_located_on_a_specific_seed(monkeypatch, capsys):
    render = Orchestrator.render_line

    def collapse(self, event):
        return re.sub(r" src=[^ ]+", " src=10.20.30.139", render(self, event))

    monkeypatch.setattr(Orchestrator, "render_line", collapse)
    args = ("REP-001", SRC, "--vendor", "fortigate", "--seed", "42")
    report = run(monkeypatch, capsys, *args, code=1)
    row = report["profiles"]["fortigate"]["fields"][SRC]
    assert row["logical_groups"] == 2 and row["native_groups"] == 1
    assert row["status"] == "collapsed" and row["first_fault"] == {"seed": 42, "line": 1}
    assert "seed 42" in run(monkeypatch, capsys, *args, code=1, markdown=True)


def test_offline_workflow_requires_multiple_groups():
    steps = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )["jobs"]["regression"]["steps"]
    [step] = [s for s in steps if "tools.rule_report" in s.get("run", "")]
    assert "--min-groups 2" in step["run"] and step["run"].count("--seed") >= 2
    assert not step.get("continue-on-error") and "if" not in step


def test_same_logical_value_splits_between_seeds(monkeypatch, capsys):
    render = Orchestrator.render_line

    def split(self, event):
        line = render(self, event)
        if event.src == "10.20.30.23":
            return line.replace(" proto=6 ", " proto=17 ")
        return line

    monkeypatch.setattr(Orchestrator, "render_line", split)
    key = "traffic:forward/proto"
    data = run(
        monkeypatch,
        capsys,
        "REP-001",
        key,
        "--vendor",
        "fortigate",
        "--seed",
        "42",
        "--seed",
        "7",
        code=1,
    )
    row = data["profiles"]["fortigate"]["fields"][key]
    assert row["first_fault"] == {"seed": 42, "line": 1}
    assert row["status"] == "split" and row["logical_groups"] == 1 and row["native_groups"] == 2


def test_truncated_second_plan_withholds_entire_review(monkeypatch, capsys):
    build = Orchestrator.build_plan

    def truncate(self, request):
        plan = build(self, request)
        if request.seed == 42:
            plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", truncate)
    data = run(monkeypatch, capsys, "REP-001", SRC, "--seed", "42", code=2)
    assert "samples" not in data and "profiles" not in data
