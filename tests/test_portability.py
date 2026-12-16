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
"""A rule grouping must preserve the distinctions it uses on the sampled plan."""

import json
import re
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, technique, key, *args, code=0):
    from tools.portability import main

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "portability",
            technique,
            "--seed",
            "1337",
            "--intensity",
            "low",
            "--group-by",
            key,
            *args,
        ],
    )
    assert main() == code
    output = capsys.readouterr()
    assert not output.err
    assert not any(s in output.out for s in ("private-value", "10.20.", "CEF:", "203.0.113."))
    report = json.loads(output.out)
    assert report["delivery"] == report["detection"] == "not_run"
    return report


def test_equivalent_keys_and_units_have_explicit_adaptations(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("portability must remain local")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    time = "traffic:forward/rt"
    proto = "traffic:forward/proto"
    session = "traffic:forward/externalId"
    data = run(monkeypatch, capsys, "REP-001", time, "--group-by", proto, "--optional", session)
    assert data["verdict"] == "adapt" and data["events"] == 98
    rows = data["profiles"]
    assert rows["fortigate"]["fields"][time]["native"] == "FTNTFGTeventtime"
    assert rows["fortigate"]["fields"][time]["changes"] == ["key"]
    assert rows["checkpoint"]["fields"][time]["changes"] == ["value"]
    assert rows["paloalto"]["fields"][proto]["changes"] == ["value"]
    assert rows["paloalto"]["fields"][session]["changes"] == ["key", "label"]
    assert rows["checkpoint"]["fields"][session]["status"] == "unmapped"
    assert rows["checkpoint"]["verdict"] == "adapt"


@pytest.mark.parametrize(
    "technique,key,logical,pan,cp",
    [
        ("REP-028", "event:system/act", 4, 4, 1),
        ("REP-022", "utm:ips/act", 2, 2, 1),
    ],
)
def test_populated_actions_can_collapse_distinct_groups(
    monkeypatch, capsys, technique, key, logical, pan, cp
):
    data = run(monkeypatch, capsys, technique, key, code=1)
    assert data["verdict"] == "blocked"
    for vendor, n in [("fortigate", logical), ("paloalto", pan), ("checkpoint", cp)]:
        row = data["profiles"][vendor]["fields"][key]
        assert row["logical_groups"] == logical and row["native_groups"] == n
        assert (row["status"] == "collapsed") == (n < logical)
    # The FortiGate system template renames act to FTNTFGTaction.
    expected = "adapt" if technique == "REP-028" else "direct"
    assert data["profiles"]["fortigate"]["verdict"] == expected


def test_action_scoped_rule_cannot_rely_on_ambiguous_action_filter(monkeypatch, capsys):
    key = "event:system@Edit/FTNTFGTcfgpath"
    data = run(monkeypatch, capsys, "REP-028", key, code=1)
    profiles = data["profiles"]
    assert profiles["fortigate"]["fields"][key]["rows"] == 8
    assert profiles["paloalto"]["fields"][key]["changes"] == ["key", "label", "action"]
    assert profiles["checkpoint"]["fields"][key]["status"] == "ambiguous_action"
    assert run(monkeypatch, capsys, "REP-028", key, "--vendor", "paloalto")["verdict"] == "adapt"


@pytest.mark.parametrize("fault", ["split", "missing", "label", "duplicate"])
def test_bad_observation_cannot_pass(monkeypatch, capsys, fault):
    render = Orchestrator.render_line
    n = 0

    def change(self, event):
        nonlocal n
        line = render(self, event)
        n += 1
        if n != 2:
            return line
        if fault == "split":
            return re.sub(" src=[^ ]+", " src=private-value", line)
        if fault == "missing":
            return line.replace(" src=", " omitted=")
        if fault == "label":
            return line.replace("cn1Label=SessionID", "cn1Label=TunnelID")
        return line + " src=private-value"

    monkeypatch.setattr(Orchestrator, "render_line", change)
    key = "traffic:forward/" + ("externalId" if fault == "label" else "src")
    data = run(
        monkeypatch,
        capsys,
        "REP-001",
        key,
        "--vendor",
        "paloalto",
        code=2 if fault == "duplicate" else 1,
    )
    if fault != "duplicate":
        field = data["profiles"]["paloalto"]["fields"][key]
        assert field["status"] == fault and field["first_fault_line"] == 2


def test_no_rows_missing_values_and_unsupported_field(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-028", "event:system@edit/act", code=2)
    assert data["verdict"] == "inconclusive"
    data = run(monkeypatch, capsys, "REP-028", "event:system/FTNTFGTcfgpath", code=1)
    assert (
        data["profiles"]["fortigate"]["fields"]["event:system/FTNTFGTcfgpath"]["status"]
        == "missing"
    )
    data = run(monkeypatch, capsys, "REP-001", "traffic:forward/externalId", code=1)
    assert data["profiles"]["checkpoint"]["verdict"] == "blocked"


def test_parser_only_and_optional_gap(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-011", "event:vpn/duser", "--optional", "event:vpn/dst")
    assert data["transferability"] == "parser-only" and data["limitation"]
    assert data["verdict"] == "direct" and len(data["plan_sha256"]) == 64


@pytest.mark.parametrize(
    "key",
    [
        "event:vpn/src",
        "traffic:forward/private-value",
        "traffic:forward@/src",
        "traffic:forward/src/foo",
    ],
)
def test_invalid_selectors_withhold_results(monkeypatch, capsys, key):
    assert "profiles" not in run(monkeypatch, capsys, "REP-001", key, code=2)


def test_duplicate_scope_or_truncation_is_inconclusive(monkeypatch, capsys):
    key = "traffic:forward/src"
    run(monkeypatch, capsys, "REP-001", key, "--optional", key, code=2)
    build = Orchestrator.build_plan

    def truncated(self, req):
        plan = build(self, req)
        plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", truncated)
    run(monkeypatch, capsys, "REP-001", key, code=2)


def test_equal_group_counts_can_hide_two_broken_relationships(monkeypatch, capsys):
    render = Orchestrator.render_line
    n = 0

    def change(self, event):
        nonlocal n
        n += 1
        line = render(self, event)
        if n == 3:
            return line.replace("FTNTFGTaction=Edit", "FTNTFGTaction=private-value")
        return line.replace("FTNTFGTaction=Delete", "FTNTFGTaction=Add")

    monkeypatch.setattr(Orchestrator, "render_line", change)
    key = "event:system/act"
    data = run(monkeypatch, capsys, "REP-028", key, "--vendor", "fortigate", code=1)
    field = data["profiles"]["fortigate"]["fields"][key]
    assert field["logical_groups"] == field["native_groups"] == 4
    assert field["status"] == "split" and field["first_fault_line"] == 5


def test_missing_action_outside_selection_does_not_prove_filter(monkeypatch, capsys):
    render = Orchestrator.render_line

    def omit(self, event):
        line = render(self, event)
        if event.action == "login":
            return line.replace(" act=", " removed=")
        return line

    monkeypatch.setattr(Orchestrator, "render_line", omit)
    key = "event:system@Edit/FTNTFGTcfgpath"
    data = run(monkeypatch, capsys, "REP-028", key, "--vendor", "paloalto", code=1)
    assert data["profiles"]["paloalto"]["fields"][key]["status"] == "ambiguous_action"


def test_reviewed_action_alternative_keeps_primary_visible(monkeypatch, capsys):
    key = "event:system/act"
    edit = "event:system@Edit/FTNTFGTcfgpath"
    scoped = "event:system@Delete/act"
    args = ("REP-028", key, "--group-by", edit, "--group-by", scoped)
    baseline = run(monkeypatch, capsys, *args, code=1)["profiles"]
    assert baseline["checkpoint"]["fields"][key]["alternative"]["native_groups"] == 4
    data = run(monkeypatch, capsys, *args, "--use-action-alternatives")
    assert data["verdict"] == "adapt"
    for vendor in ("fortigate", "paloalto"):
        assert baseline[vendor] == data["profiles"][vendor]
    fields = data["profiles"]["checkpoint"]["fields"]
    assert fields[key]["native"] == "operation"
    assert fields[key]["primary"]["status"] == "collapsed"
    assert fields[key]["primary"]["native_groups"] == 1
    assert fields[edit]["native"] == "object_name" and fields[edit]["rows"] == 8
    assert fields[edit]["action_key"] == "operation"
    assert fields[edit]["primary"]["status"] == "ambiguous_action"
    assert fields[scoped]["native"] == fields[scoped]["action_key"] == "operation"
    for selector, field in fields.items():
        assert field["status"] == "adapt"
        assert field["checked_action_rows"] == 14
        assert field["checked_actions"] == 4
        alternative = baseline["checkpoint"]["fields"][selector]["alternative"]
        assert alternative == {k: v for k, v in field.items() if k != "primary"}


@pytest.mark.parametrize("fault", ["omit", "split", "collapse", "swap", "verdict", "vendor"])
def test_action_alternative_requires_whole_family_semantics(monkeypatch, capsys, fault):
    render = Orchestrator.render_line
    changed = False

    def corrupt(self, event):
        nonlocal changed
        line = render(self, event)
        if fault == "swap":
            return (
                line.replace("Add Object", "tmp")
                .replace("Delete Object", "Add Object")
                .replace("tmp", "Delete Object")
            )
        if event.action != "login" or changed:
            return line
        changed = True
        old, new = {
            "omit": ("operation=", "removed="),
            "split": ("Log In", "private-value"),
            "collapse": ("Log In", "Add Object"),
            "verdict": ("act=Accept", "act=Reject"),
            "vendor": ("|Check Point|", "|Other|"),
        }[fault]
        assert old in line
        return line.replace(old, new)

    monkeypatch.setattr(Orchestrator, "render_line", corrupt)
    key = "event:system@Edit/FTNTFGTcfgpath"
    data = run(
        monkeypatch,
        capsys,
        "REP-028",
        key,
        "--vendor",
        "checkpoint",
        "--use-action-alternatives",
        code=1,
    )
    row = data["profiles"]["checkpoint"]["fields"][key]
    assert "alternative" not in row and "primary" not in row
    assert row["status"] == "ambiguous_action"


def test_alternative_never_hides_unrelated_fault_or_ips_loss(monkeypatch, capsys):
    option = "--use-action-alternatives"
    path = "event:system/FTNTFGTcfgpath"
    data = run(
        monkeypatch, capsys, "REP-028", path, "--optional", "event:system/act", option, code=1
    )
    rows = data["profiles"]["checkpoint"]["fields"]
    assert rows[path]["status"] == "missing"
    assert rows["event:system/act"]["status"] == "adapt"
    key = "utm:ips/act"
    data = run(monkeypatch, capsys, "REP-022", key, option, code=1)
    for vendor, expected in [("paloalto", "adapt"), ("checkpoint", "collapsed")]:
        field = data["profiles"][vendor]["fields"][key]
        assert field["status"] == expected and "alternative" not in field


def test_alternative_cannot_infer_an_unseen_action(monkeypatch, capsys):
    key = "event:system@Delete/act"
    data = run(
        monkeypatch,
        capsys,
        "REP-028",
        key,
        "--seed",
        "42",
        "--optional",
        "event:system/act",
        "--use-action-alternatives",
        code=2,
    )
    fields = data["profiles"]["checkpoint"]["fields"]
    assert fields[key]["status"] == "no_rows"
    assert fields["event:system/act"]["checked_actions"] == 3
