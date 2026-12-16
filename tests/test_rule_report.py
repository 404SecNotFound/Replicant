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
"""Exercise review decisions on real presets and controlled renderer faults."""

import json
import re
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, technique, key, *options, code=0, markdown=False):
    from tools.rule_report import main

    def forbidden(*args, **kwargs):
        pytest.fail("a compatibility review must stay local")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    command = [
        "rule_report",
        technique,
        "--seed",
        "1337",
        "--intensity",
        "low",
        "--group-by",
        key,
        *options,
    ]
    monkeypatch.setattr(sys, "argv", command if markdown else command + ["--json"])
    assert main() == code
    out = capsys.readouterr()
    assert not out.err
    assert not any(x in out.out for x in ("CEF:", "private-value", "10.20.", "203.0.113."))
    if markdown:
        return out.out
    result = json.loads(out.out)
    assert result["delivery"] == result["detection"] == "not_run"
    return result


def test_report_adaptations_and_optional_gaps(monkeypatch, capsys):
    time, session, src = ("traffic:forward/" + k for k in ("rt", "externalId", "src"))
    args = ("REP-001", src, "--group-by", time, "--optional", session)
    data = run(monkeypatch, capsys, *args)
    assert data["verdict"] == "adapt" and data["events"] == 98
    assert len(data["plan_sha256"]) == 64
    profiles = data["profiles"]
    assert profiles["paloalto"]["verdict"] == "direct"
    assert "SessionID" in profiles["paloalto"]["fields"][session]["next_step"]
    cp = profiles["checkpoint"]["fields"]
    assert cp[session]["verdict"] == "blocked" and not cp[session]["required"]
    assert cp[src]["present"] == cp[src]["matched"] == cp[src]["rows"] == 98
    assert cp[src]["logical_groups"] == 1 and cp[src]["verdict"] == "direct"
    assert "millisecond" in cp[time]["next_step"]
    assert "FTNTFGTeventtime" in profiles["fortigate"]["fields"][time]["next_step"]
    md = run(monkeypatch, capsys, *args, markdown=True)
    for token in (
        "optional",
        "checkpoint",
        "unmapped",
        "98/98",
        "SessionID",
        "not_run",
        data["plan_sha256"],
        "millisecond",
    ):
        assert token in md


def test_native_actions_can_match_values_and_still_be_blocked(monkeypatch, capsys):
    key = "utm:ips/act"
    data = run(monkeypatch, capsys, "REP-022", key, code=1)
    assert data["profiles"]["fortigate"]["verdict"] == "direct"
    pan = data["profiles"]["paloalto"]["fields"][key]
    cp = data["profiles"]["checkpoint"]["fields"][key]
    for field in (pan, cp):
        assert field["matched"] == field["present"] == 38
        assert field["logical_groups"] == 2
    assert cp["status"] == "collapsed" and cp["verdict"] == "blocked"
    assert cp["native_groups"] == 1
    assert pan["native_groups"] == 2 and pan["verdict"] == "adapt"


def test_pan_ips_action_filter_is_distinct_on_both_controls(monkeypatch, capsys):
    key = "utm:ips@block/FTNTFGTattackid"
    data = run(monkeypatch, capsys, "REP-022", key, code=1)
    pan = data["profiles"]["paloalto"]["fields"][key]
    assert pan["verdict"] == "adapt" and pan["action_key"] == "act"
    assert pan["matched"] == pan["rows"] == 10 and pan["action_rows"] == 38
    assert data["profiles"]["checkpoint"]["fields"][key]["status"] == "ambiguous_action"


def test_equal_grouping_cannot_hide_uniformly_wrong_values(monkeypatch, capsys):
    render = Orchestrator.render_line

    def change(self, event):
        return re.sub(r" dpt=\d+", " dpt=44321", render(self, event))

    monkeypatch.setattr(Orchestrator, "render_line", change)
    key = "traffic:forward/dpt"
    data = run(monkeypatch, capsys, "REP-001", key, "--vendor", "checkpoint", code=1)
    row = data["profiles"]["checkpoint"]["fields"][key]
    assert row["status"] == "adapt" and row["matched"] == 0
    assert row["faults"] == {"changed": 98} and row["first_fault_line"] == 1
    assert row["verdict"] == "blocked"


def test_scoped_checks_include_other_action_translations(monkeypatch, capsys):
    key = "event:system@Edit/FTNTFGTcfgpath"
    data = run(monkeypatch, capsys, "REP-028", key, code=1)
    assert data["profiles"]["checkpoint"]["fields"][key]["status"] == "ambiguous_action"
    pan = data["profiles"]["paloalto"]["fields"][key]
    assert pan["matched"] == pan["rows"] == 8 and pan["action_rows"] == 14
    assert "Path" in pan["next_step"]
    render = Orchestrator.render_line

    def change(self, event):
        return render(self, event).replace(" act=login ", " act=private-value ")

    monkeypatch.setattr(Orchestrator, "render_line", change)
    data = run(monkeypatch, capsys, "REP-028", key, "--vendor", "paloalto", code=1)
    pan = data["profiles"]["paloalto"]["fields"][key]
    assert pan["action_faults"] == {"changed": 2} and pan["first_fault_line"] == 1


def test_parser_only_and_partially_populated_key(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-011", "event:vpn/duser", markdown=True)
    assert "parser-only" in data
    key = "event:system/FTNTFGTcfgpath"
    data = run(monkeypatch, capsys, "REP-028", key, code=1)
    row = data["profiles"]["fortigate"]["fields"][key]
    assert row["present"] == row["matched"] == 12 and row["rows"] == 14
    assert row["first_fault_line"] == 1 and row["status"] == "missing"


def test_no_rows_and_bad_inputs_never_pass(monkeypatch, capsys):
    key = "event:system@edit/act"
    data = run(monkeypatch, capsys, "REP-028", key, code=2)
    assert data["profiles"]["checkpoint"]["fields"][key]["status"] == "no_rows"
    for bad in ("event:system/private-value", "event:system@bad|x/act", "event:vpn/src"):
        data = run(monkeypatch, capsys, "REP-028", bad, code=2)
        assert "profiles" not in data
    key = "event:system/act"
    data = run(monkeypatch, capsys, "REP-028", key, "--optional", key, markdown=True, code=2)
    assert "inconclusive" in data


@pytest.mark.parametrize("fault", ["duplicate", "truncated", "wrong_vendor"])
def test_bad_evidence_cannot_produce_recommendations(monkeypatch, capsys, fault):
    render = Orchestrator.render_line
    build = Orchestrator.build_plan

    def broken(self, request):
        plan = build(self, request)
        plan.truncated = fault == "truncated"
        return plan

    def change(self, event):
        line = render(self, event)
        if fault == "duplicate":
            return line + " src=private-value"
        return line.replace("|Fortinet|", "|Other|")

    monkeypatch.setattr(Orchestrator, "build_plan", broken)
    monkeypatch.setattr(Orchestrator, "render_line", change)
    data = run(monkeypatch, capsys, "REP-001", "traffic:forward/src", code=2)
    assert data["verdict"] == "inconclusive" and "profiles" not in data
