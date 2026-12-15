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
"""Cross-profile field checks must measure rendered values on the requested family."""

import json
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def review(monkeypatch, capsys, *args, expected=0):
    from tools.field_review import main

    monkeypatch.setattr(sys, "argv", ["field_review", *args])
    assert main() == expected
    output = capsys.readouterr()
    assert not output.err
    assert all(s not in output.out for s in ["private-value", "10.20.", "203.0.113.", "CEF:"])
    data = json.loads(output.out)
    assert data["delivery"] == data["detection"] == "not_run"
    return data


def test_record_families_and_native_names(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("review must stay local")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    selectors = ["event:vpn/FTNTFGTtunnelip", "event:system/duser", "traffic:forward/dst"]
    data = review(
        monkeypatch,
        capsys,
        "REP-018",
        "--require",
        selectors[0],
        "--require",
        selectors[1],
        "--require",
        selectors[2],
        "--optional",
        "event:vpn/dst",
    )
    assert data["events"] == 10 and data["seed"] == 1337 and data["intensity"] == "low"
    assert data["verdict"] == "pass" and len(data["plan_sha256"]) == 64
    for vendor, key in [
        ("fortigate", "FTNTFGTtunnelip"),
        ("paloalto", "PanOSPrivateIPv4"),
        ("checkpoint", "office_mode_ip"),
    ]:
        profile = data["profiles"][vendor]
        assert profile["verdict"] == "pass"
        fields = profile["fields"]
        assert fields[selectors[0]]["native"] == key
        assert [fields[k]["present"] for k in selectors] == [2, 4, 4]
        assert all(fields[k]["status"] == "complete" and fields[k]["required"] for k in selectors)
        optional = fields["event:vpn/dst"]
        assert not optional["required"] and optional["status"] == "unmapped"
        assert optional["native"] is None and optional["rows"] == 2


def test_required_mapping_blocks_only_affected_vendor(monkeypatch, capsys):
    key = "traffic:forward/externalId"
    data = review(monkeypatch, capsys, "REP-001", "--require", key, expected=1)
    assert data["verdict"] == "blocked"
    profiles = data["profiles"]
    assert profiles["checkpoint"]["verdict"] == "blocked"
    assert profiles["checkpoint"]["fields"][key]["status"] == "unmapped"
    assert profiles["paloalto"]["fields"][key]["native"] == "cn1"
    assert profiles["fortigate"]["fields"][key]["present"] == 98
    assert profiles["paloalto"]["verdict"] == profiles["fortigate"]["verdict"] == "pass"


@pytest.mark.parametrize("importance", ["--require", "--optional"])
def test_one_blank_is_visible_and_optional_does_not_block(monkeypatch, capsys, importance):
    original = Orchestrator.render_line
    changed = False

    def blank(self, event, **options):
        nonlocal changed
        line = original(self, event, **options)
        if not changed and self.profile.name == "fortigate" and event.subtype == "vpn":
            changed = True
            return line.replace(" duser=", " omitted=", 1) + " duser=   "
        return line

    monkeypatch.setattr(Orchestrator, "render_line", blank)
    key = "event:vpn/duser"
    code = 1 if importance == "--require" else 0
    data = review(
        monkeypatch,
        capsys,
        "REP-018",
        "--require",
        "event:system/duser",
        importance,
        key,
        expected=code,
    )
    row = data["profiles"]["fortigate"]["fields"][key]
    assert changed and row["status"] == "missing" and row["first_missing_line"] == 1
    assert row["present"] == 1 and row["rows"] == 2
    assert data["profiles"]["checkpoint"]["verdict"] == "pass"


def test_parser_only_and_full_plan(monkeypatch, capsys):
    data = review(
        monkeypatch,
        capsys,
        "REP-016",
        "--intensity",
        "high",
        "--require",
        "dns:dns-response/FTNTFGTqname",
    )
    assert data["transferability"] == "parser-only" and data["limitation"]
    assert data["events"] == 12800
    for profile in data["profiles"].values():
        assert profile["fields"]["dns:dns-response/FTNTFGTqname"]["present"] == 12800


@pytest.mark.parametrize("fault", ["missing_family", "truncated", "duplicate_field"])
def test_incomplete_measurement_never_passes(monkeypatch, capsys, fault):
    original = Orchestrator.build_plan

    def alter(self, request):
        plan = original(self, request)
        if fault == "missing_family":
            plan.events = [e for e in plan.events if e.subtype != "vpn"]
        if fault == "truncated":
            plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", alter)
    if fault == "duplicate_field":
        render = Orchestrator.render_line
        monkeypatch.setattr(
            Orchestrator, "render_line", lambda self, e: render(self, e) + " src=private-value"
        )
    data = review(monkeypatch, capsys, "REP-018", "--require", "event:vpn/src", expected=2)
    assert data["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    "args",
    [
        ("REP-999", "--require", "event:vpn/src"),
        ("REP-018", "--require", "event:vpn/private-value"),
        ("REP-018", "--require", "duser"),
        ("REP-018", "--require", "dns:dns-response/src"),
        ("REP-011", "--require", "event:vpn/duser", "--optional", "event:vpn/duser"),
        ("REP-011", "--require", "event:vpn/duser", "--require", "event:vpn/duser"),
        ("REP-011", "--require", "event:vpn/duser", "--seed", "-1"),
    ],
)
def test_bad_requirements_withhold_output(monkeypatch, capsys, args):
    data = review(monkeypatch, capsys, *args, expected=2)
    assert data["verdict"] == "inconclusive" and "profiles" not in data


def test_configuration_path_gap_is_limited_to_login_actions(monkeypatch, capsys):
    key = "event:system/FTNTFGTcfgpath"
    data = review(monkeypatch, capsys, "REP-028", "--require", key, expected=1)
    for profile in data["profiles"].values():
        field = profile["fields"][key]
        assert (field["rows"], field["present"]) == (14, 12)
        assert field["missing_by_action"] == {"login": 2}


def test_select_actions_independently_and_keep_family_totals(monkeypatch, capsys):
    path = "FTNTFGTcfgpath"
    actions = {"Edit": 8, "Add": 3, "Delete": 1}
    required = [f"event:system@{a}/{path}" for a in actions]
    family = f"event:system/{path}"
    data = review(
        monkeypatch,
        capsys,
        "REP-028",
        "--intensity",
        "low",
        "--seed",
        "1337",
        *[arg for key in required for arg in ("--require", key)],
        "--require",
        "event:system@login/duser",
        "--optional",
        family,
    )
    assert data["actions_by_family"] == {"event:system": {**actions, "login": 2}}
    for profile in data["profiles"].values():
        fields = profile["fields"]
        for key, n in zip(required, actions.values(), strict=True):
            assert fields[key]["rows"] == fields[key]["present"] == n
        assert fields["event:system@login/duser"]["present"] == 2
        assert fields[family]["rows"] == 14
        assert fields[family]["missing_by_action"] == {"login": 2}


@pytest.mark.parametrize("flag,code", [("--optional", 0), ("--require", 2)])
def test_action_absent_from_family_is_never_complete(monkeypatch, capsys, flag, code):
    key = "event:system@edit/FTNTFGTcfgpath"
    data = review(
        monkeypatch, capsys, "REP-028", "--require", "event:system/duser", flag, key, expected=code
    )
    for profile in data["profiles"].values():
        assert profile["fields"][key]["status"] == "no_rows"
    assert "Edit" in data["actions_by_family"]["event:system"]


def test_scoped_missing_line_is_relative_to_full_plan(monkeypatch, capsys):
    render = Orchestrator.render_line

    def drop(self, event):
        line = render(self, event)
        if self.profile.name == "fortigate" and event.action == "Delete":
            return line.replace(" FTNTFGTcfgpath=", " omitted=")
        return line

    monkeypatch.setattr(Orchestrator, "render_line", drop)
    key = "event:system@Delete/FTNTFGTcfgpath"
    data = review(monkeypatch, capsys, "REP-028", "--require", key, expected=1)
    row = data["profiles"]["fortigate"]["fields"][key]
    assert row["first_missing_line"] == 4 and row["missing_by_action"] == {"Delete": 1}
    assert data["profiles"]["checkpoint"]["verdict"] == "pass"


@pytest.mark.parametrize("suffix", ["@", "@Edit@login", "@ Edit", "@*", "@login,Edit"])
def test_malformed_action_does_not_weaken_an_optional_check(monkeypatch, capsys, suffix):
    data = review(
        monkeypatch,
        capsys,
        "REP-028",
        "--require",
        "event:system/duser",
        "--optional",
        f"event:system{suffix}/src",
        expected=2,
    )
    assert "profiles" not in data
