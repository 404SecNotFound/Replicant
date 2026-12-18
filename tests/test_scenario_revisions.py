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
"""Check parser revisions on one exact scenario, including overlapping joins."""

import hashlib
import json
import sys

import pytest

from replicant.config.settings import VENDORS
from tools import scenario_check


@pytest.fixture
def compare(tmp_path, monkeypatch, capsys):
    def run(edit, *, vendor="fortigate", scenario="SCEN-005", code=1):
        root = tmp_path / "chain"
        scenario_check.check(vendor, 1337, root, None, scenario)
        raw = (root / "local.json").read_bytes()
        baseline, candidate = json.loads(raw), json.loads(raw)
        baseline.update(parser_revision="v1")
        candidate.update(parser_revision="v2")
        edit(baseline, candidate)
        candidate["events"].reverse()
        paths = [root / "old", root / "new"]
        for path, data in zip(paths, (baseline, candidate), strict=True):
            path.write_text(json.dumps(data))
        args = ["scenario_check", "--vendor", vendor, "--scenario", scenario, "--compare"]
        monkeypatch.setattr(sys, "argv", [*args, *map(str, paths)])
        assert scenario_check.main() == code
        out = capsys.readouterr()
        assert not out.err
        assert all(key not in out.out for key in ("private", "10.20.", "CEF:", str(tmp_path)))
        report = json.loads(out.out)
        assert report["detection"] == report["delivery"] == "not_run"
        if code == 2:
            assert report["verdict"] == "inconclusive"
            assert not {"changes", "candidate", "baseline"} & report.keys()
            return report
        assert report["verdict"] == report["candidate"]["verdict"] == ("fail" if code else "pass")
        assert report["telemetry_sha256"] == baseline["telemetry_sha256"]
        for side, path in zip(("baseline", "candidate"), paths, strict=True):
            assert report[side]["export_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        return report

    return run


@pytest.mark.parametrize("vendor", VENDORS)
def test_equal_totals_do_not_hide_moved_faults(compare, vendor):
    def edit(old, new):
        old["events"][233]["fields"].pop("src")
        new["events"][215]["fields"]["tunnelip"] = "private"
        old["events"][234]["fields"]["dpt"] = "445"
        new["events"][234]["fields"]["dpt"] = None

    report = compare(edit, vendor=vendor)
    assert report["baseline"]["matched"] == report["candidate"]["matched"] == 377
    assert report["regression"]
    changes = report["changes"]
    assert changes["newly_broken"] == [
        dict(
            line=216,
            field="tunnelip",
            before="pass",
            after="changed",
            checks=["vpn_to_path", "login_path"],
        )
    ]
    assert changes["recovered"] == [
        dict(line=234, field="src", before="missing", after="pass", checks=["path_to_shares"])
    ]
    assert changes["persistent"][0]["before"] == "type"
    assert changes["persistent"][0]["after"] == "missing"


def test_row_loss_masks_fields_in_either_direction(compare):
    def edit(old, new):
        old["events"][0]["fields"]["eventtime"] = 0
        old["events"].append(old["events"][1])
        new["events"][1]["fields"]["src"] = "private"
        del new["events"][0]

    changes = compare(edit)["changes"]
    assert [(r["line"], r["field"]) for r in changes["unassessed"]] == [
        (1, "eventtime"),
        (2, "src"),
    ]
    assert [(r["field"], r["after"]) for r in changes["newly_broken"]] == [("row", "missing")]
    assert [(r["field"], r["before"]) for r in changes["recovered"]] == [("row", "duplicate")]


@pytest.mark.parametrize(
    "scenario,line,field",
    [("SCEN-001", 2049, "dst"), ("SCEN-003", 2107, "vpn_outcome"), ("SCEN-004", 565, "out_bytes")],
)
def test_complete_recovery(compare, scenario, line, field):
    def edit(old, new):
        old["events"][line - 1]["fields"].pop(field)

    result = compare(edit, scenario=scenario, code=0)
    [fixed] = result["changes"]["recovered"]
    assert (fixed["line"], fixed["field"]) == (line, field)
    assert len(fixed["checks"]) == (1 if scenario == "SCEN-004" else 2)
    assert result["baseline"]["verdict"] == "fail" and not result["regression"]


@pytest.mark.parametrize("fault", ["parser", "revision", "digest", "incomplete", "line", "unknown"])
def test_incompatible_exports_have_no_changes(compare, fault):
    def edit(old, new):
        if fault == "parser":
            new["parser"] = "private"
        if fault == "revision":
            old["parser_revision"] = " v2 "
        if fault == "digest":
            old["telemetry_sha256"] = "0" * 64
        if fault == "incomplete":
            new["complete"] = False
        if fault == "line":
            new["events"][0]["line"] = 10000
        if fault == "unknown":
            old["events"][0]["fields"]["private"] = "private"

    compare(edit, code=2)


def test_persistent_failure_is_not_a_pass(compare):
    def edit(old, new):
        for export in (old, new):
            export["events"].pop()

    report = compare(edit)
    assert report["verdict"] == "fail" and not report["regression"]
    assert report["changes"]["persistent"][0]["line"] == 379


def test_repeated_pair_is_inconclusive(monkeypatch, capsys):
    monkeypatch.setattr(
        sys, "argv", ["scenario_check", "--compare", "a", "b", "--compare", "b", "c"]
    )
    assert scenario_check.main() == 2
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "inconclusive" and "candidate" not in report
