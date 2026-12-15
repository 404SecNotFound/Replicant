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
"""Exercise typed field comparisons on the real catalog with controlled rendering faults."""

import json
import re
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, technique="REP-001", *options, code=0):
    from tools.value_review import main

    monkeypatch.setattr(sys, "argv", ["value_review", technique, "--seed", "1337", *options])
    assert main() == code
    out = capsys.readouterr()
    assert not out.err and not any(s in out.out for s in ("private-value", "10.20.", "CEF:"))
    data = json.loads(out.out)
    assert data["delivery"] == data["detection"] == "not_run"
    return data


def test_typed_fields_and_unmapped_session(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("must never send")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    data = run(monkeypatch, capsys)
    assert data["events"] == 98 and data["intensity"] == "low"
    for row in data["profiles"].values():
        assert row["verdict"] == "pass"
        for key in ["src", "dst", "dpt", "proto", "rt", "in", "out"]:
            field = row["fields"][f"traffic:forward/{key}"]
            assert field["planned"] == field["matched"] == 98
    key = "traffic:forward/externalId"
    cp = data["profiles"]["checkpoint"]["fields"][key]
    assert cp["status"] == "unmapped" and cp["planned"] == 98 and cp["matched"] == 0
    assert data["profiles"]["paloalto"]["fields"][key]["native"] == "cn1"
    strict = run(monkeypatch, capsys, "REP-001", "--require-all", code=1)
    assert strict["profiles"]["checkpoint"]["verdict"] == "blocked"
    assert strict["profiles"]["fortigate"]["verdict"] == "pass"
    assert data["plan_sha256"] == strict["plan_sha256"]


@pytest.mark.parametrize(
    "technique,key,count",
    [
        ("REP-028", "event:system/FTNTFGTcfgpath", 12),
        ("REP-028", "event:system/act", 14),
        ("REP-018", "event:vpn/duser", 2),
        ("REP-018", "traffic:forward/dst", 4),
        ("REP-022", "utm:ips/FTNTFGTseverity", 38),
        ("REP-022", "utm:ips/act", 38),
        ("REP-011", "event:vpn/FTNTFGTtunnelip", 2),
    ],
)
def test_planned_rows_and_vendor_translations(monkeypatch, capsys, technique, key, count):
    data = run(monkeypatch, capsys, technique, "--require-all")
    for profile in data["profiles"].values():
        field = profile["fields"][key]
        assert field["planned"] == field["matched"] == count
        if technique == "REP-018":
            assert profile["fields"]["event:vpn/dst"]["status"] == "not_applicable"


@pytest.mark.parametrize(
    "vendor,logical,key,replacement,fault",
    [
        ("fortigate", "src", "src", "private-value", "invalid"),
        ("fortigate", "out", "out", "-1", "invalid"),
        ("fortigate", "in", "in", "٣", "invalid"),
        ("paloalto", "proto", "proto", "6", "invalid"),
        ("paloalto", "proto", "proto", "udp", "changed"),
        ("paloalto", "externalId", "cn1Label", "TunnelID", "invalid"),
        ("checkpoint", "rt", "rt", "1752586800001", "invalid"),
        ("checkpoint", "rt", "rt", "1000", "changed"),
        ("checkpoint", "dpt", "dpt", "65536", "invalid"),
        ("checkpoint", "dpt", "dpt", "12", "changed"),
        ("checkpoint", "dst", "dst", "", "missing"),
    ],
)
def test_one_bad_value_is_localized(monkeypatch, capsys, vendor, logical, key, replacement, fault):
    render = Orchestrator.render_line
    n = 0

    def change(self, event):
        nonlocal n
        line = render(self, event)
        if self.profile.name == vendor:
            n += 1
            if n == 2:
                return re.sub(f" {key}=[^ ]+", f" {key}={replacement}", line)
        return line

    monkeypatch.setattr(Orchestrator, "render_line", change)
    data = run(monkeypatch, capsys, code=1)
    assert [k for k, v in data["profiles"].items() if v["verdict"] == "blocked"] == [vendor]
    field = data["profiles"][vendor]["fields"][f"traffic:forward/{logical}"]
    assert field["matched"] == 97 and field["first_fault_line"] == 2
    assert field["faults"] == {fault: 1}


def test_full_plan_and_parser_only(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-016", "--intensity", "high")
    assert data["transferability"] == "parser-only" and data["limitation"]
    for profile in data["profiles"].values():
        assert profile["fields"]["dns:dns-response/FTNTFGTqname"]["matched"] == 12800


@pytest.mark.parametrize("fault", ["truncated", "missing_family", "duplicate", "absent_signal"])
def test_incomplete_inputs_do_not_pass(monkeypatch, capsys, fault):
    build = Orchestrator.build_plan

    def incomplete(self, request):
        plan = build(self, request)
        if fault == "truncated":
            plan.truncated = True
        if fault == "missing_family":
            plan.events = [e for e in plan.events if e.subtype != "vpn"]
        if fault == "absent_signal":
            for event in plan.events:
                event.dst = None
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", incomplete)
    if fault == "duplicate":
        render = Orchestrator.render_line
        monkeypatch.setattr(
            Orchestrator, "render_line", lambda self, e: render(self, e) + " src=private-value"
        )
    data = run(monkeypatch, capsys, "REP-018", code=2)
    assert data["verdict"] == "inconclusive" and "profiles" not in data


def test_timestamp_cannot_switch_header_and_units_together(monkeypatch, capsys):
    render = Orchestrator.render_line

    def wrong_vendor(self, event):
        line = render(self, event)
        if self.profile.name == "checkpoint":
            return line.replace("Check Point|", "Palo Alto Networks|").replace(
                f"rt={event.eventtime}000", f"rt={event.eventtime}"
            )
        return line

    monkeypatch.setattr(Orchestrator, "render_line", wrong_vendor)
    data = run(monkeypatch, capsys, code=1)
    times = data["profiles"]["checkpoint"]["fields"]["traffic:forward/rt"]
    assert times["faults"] == {"invalid": 98}
