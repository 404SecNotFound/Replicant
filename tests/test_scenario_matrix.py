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
"""Check a single rule change across three independently validated scenario exports."""

import json
import sys

import pytest

from replicant.config.settings import VENDORS
from tools import scenario_alerts as alerts
from tools import scenario_check


@pytest.fixture(scope="module")
def examples(tmp_path_factory):
    root = tmp_path_factory.mktemp("private")
    for name in ("SCEN-004", "SCEN-005"):
        plan = alerts._plan(name, 1337)
        for vendor in VENDORS:
            folder = root / name / vendor
            info = scenario_check.check(vendor, 1337, folder, None, name)
            assert alerts._exercise(folder, plan, info["export_sha256"])["verdict"] == "pass"
    return root


@pytest.fixture
def run(examples, tmp_path, monkeypatch, capsys):
    def invoke(*flags, scenario="SCEN-005", vendors=VENDORS, edit=None):
        from tools import scenario_matrix

        args = ["matrix", "--scenario", scenario, *flags]
        for vendor in vendors:
            root = examples / scenario / vendor
            files = [root / file for file in ("local.json", "baseline.json", "unchanged.json")]
            if edit and vendor == "paloalto":
                edit(root, files)
            args.extend(["--profile", vendor, *map(str, files)])
        monkeypatch.setattr(sys, "argv", args)
        code = scenario_matrix.main()
        output = capsys.readouterr()
        assert (
            not output.err and "private" not in output.out and "scorer exercise" not in output.out
        )
        data = json.loads(output.out)
        assert data["delivery"] == data["detection"] == "not_run"
        return code, data

    return invoke


def update(path, changes, folder):
    data = json.loads(path.read_bytes())
    out = folder / path.name
    out.write_text(json.dumps({**data, **changes}))
    return out


@pytest.mark.parametrize("name", ["SCEN-004", "SCEN-005"])
def test_complete_profiles_have_distinct_inputs_on_the_same_plan(run, name):
    code, data = run(scenario=name, vendors=list(reversed(VENDORS)))
    assert code == 0 and data["verdict"] == "pass" and data["failed_profiles"] == []
    assert list(data["profiles"]) == list(VENDORS)
    assert len({v["parsed_sha256"] for v in data["profiles"].values()}) == 3
    assert all(v["candidate"]["clean"] and not v["regressions"] for v in data["profiles"].values())
    assert data["plan_sha256"] and data["clean_profiles"] == 3


@pytest.mark.parametrize(
    "case,metric",
    [("missed", "missed"), ("partial", "partial"), ("noisy", "false_alerts"), ("mixed", "mixed")],
)
def test_one_failed_profile_blocks_the_change(run, tmp_path, case, metric):
    def edit(root, files):
        files[2] = update(root / (case + ".json"), dict(rule_revision="unchanged"), tmp_path)

    code, data = run(edit=edit)
    assert code == 1 and data["failed_profiles"] == ["paloalto"] and data["clean_profiles"] == 2
    assert metric in data["profiles"]["paloalto"]["regressions"]


def test_a_persistent_miss_cannot_pass_as_no_regression(run, tmp_path):
    def edit(root, files):
        for i in [1, 2]:
            files[i] = update(files[i], dict(alerts=[]), tmp_path)

    code, data = run(edit=edit)
    assert code == 1 and data["profiles"]["paloalto"]["regressions"] == ["require_clean"]


def test_delay_budget_applies_per_profile(run):
    code, data = run("--max-delay-seconds", "812")
    assert code == 0 and data["max_delay_seconds"] == 812
    code, data = run("--max-delay-seconds", "811")
    assert code == 1 and data["failed_profiles"] == list(VENDORS)
    assert all(row["regressions"] == ["max_delay_seconds"] for row in data["profiles"].values())


@pytest.mark.parametrize(
    "fault",
    [
        "parser",
        "missed_row",
        "swapped",
        "revision",
        "rule",
        "window",
        "partial",
        "file",
        "duplicate",
        "disagree",
    ],
)
def test_unbound_evidence_withholds_all_profiles(run, tmp_path, fault):
    def edit(root, files):
        if fault == "parser":
            files[0] = root.parent / "checkpoint" / "local.json"
        if fault == "missed_row":
            events = json.loads(files[0].read_bytes())["events"]
            files[0] = update(files[0], dict(events=events[1:]), tmp_path)
        if fault == "swapped":
            files[1], files[2] = files[2], files[1]
        if fault == "revision":
            files[2] = update(files[2], dict(rule_revision="private"), tmp_path)
        if fault in ("rule", "window"):
            change = dict(rule="private") if fault == "rule" else dict(observed_from=0)
            for i in [1, 2]:
                files[i] = update(files[i], change, tmp_path)
        if fault == "partial":
            files[2] = update(files[2], dict(complete=False), tmp_path)
        if fault == "file":
            files[1] = tmp_path / "private"
        if fault == "duplicate":
            out = tmp_path / "invalid.json"
            out.write_text('{"complete":true,' + files[2].read_text()[1:])
            files[2] = out
        if fault == "disagree":
            files[2] = root.parent / "fortigate" / "unchanged.json"

    code, data = run(edit=edit)
    assert code == 2 and data["verdict"] == "inconclusive" and data["vendor"] == "paloalto"
    assert "profiles" not in data and "clean_profiles" not in data


@pytest.mark.parametrize(
    "vendors,flags",
    [
        (VENDORS[:2], []),
        ([VENDORS[0]] * 3, []),
        (VENDORS, ["--seed", "1337", "--seed", "42"]),
        (VENDORS, ["--max-delay-seconds", "-1"]),
        (VENDORS, ["--seed", "-1"]),
        (VENDORS, ["--max-delay-seconds", "1", "--max-delay-seconds", "2"]),
    ],
)
def test_invalid_scope_rejected_before_reading_profiles(run, monkeypatch, vendors, flags):
    monkeypatch.setattr(scenario_check, "check", lambda *_: pytest.fail("opened profile"))
    code, data = run(*flags, vendors=vendors)
    assert code == 2 and "profiles" not in data
