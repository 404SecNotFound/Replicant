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
"""Check that observed SCEN-005 joins depend on complete, line-bound parser output."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

from replicant.config.settings import VENDORS


def invoke(monkeypatch, capsys, *args):
    from tools.scenario_check import main

    monkeypatch.setattr(sys, "argv", ["scenario_check", *map(str, args)])
    code = main()
    output = capsys.readouterr()
    assert not output.err and "private-value" not in output.out
    data = json.loads(output.out)
    assert data["detection"] == "not_run"
    return code, data


@pytest.fixture
def fixture(tmp_path, monkeypatch, capsys):
    root = tmp_path / "case"
    code, _ = invoke(monkeypatch, capsys, "--prepare", root)
    assert code == 0
    return json.loads((root / "local.json").read_bytes())


def score(fixture, tmp_path, monkeypatch, capsys):
    export = tmp_path / "parsed.json"
    export.write_text(json.dumps(fixture))
    return invoke(monkeypatch, capsys, "--export", export)


@pytest.mark.parametrize("vendor", VENDORS)
def test_local_and_reordered_export(tmp_path, vendor, monkeypatch, capsys):
    root = tmp_path / vendor
    code, local = invoke(monkeypatch, capsys, "--vendor", vendor, "--prepare", root)
    assert code == 0 and local["source"] == "local"
    raw = (root / "telemetry.cef").read_bytes()
    assert local["telemetry_sha256"] == hashlib.sha256(raw).hexdigest()
    assert len(raw.splitlines()) == local["matched"] == 379
    assert not any(tag in raw for tag in (b"positive", b"negative", b"REP-", b"SCEN-"))
    assert local["verdict"] == "pass" and local["problems"] == []
    assert {k: v["checked"] for k, v in local["checks"].items()} == {
        "vpn_to_path": 98,
        "login_path": 9,
        "path_to_shares": 68,
        "benign": 208,
    }
    assert all(c["status"] == "pass" for c in local["checks"].values())
    export = json.loads((root / "local.json").read_bytes())
    export["events"].reverse()
    export.update(parser="synthetic", parser_revision="fixture-1")
    path = tmp_path / "example.json"
    path.write_text(json.dumps(export))
    code, report = invoke(monkeypatch, capsys, "--export", path, "--vendor", vendor)
    assert code == 0 and report["source"] == "export"
    assert report["checks"] == local["checks"]
    assert report["parser_revision"] == "fixture-1"
    assert report["export_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("line", "field", "bad", "failed"),
    [
        (1, "tunnelip", None, {"vpn_to_path"}),
        (1, "eventtime", 1752637200, {"vpn_to_path"}),
        (216, "tunnelip", "private-value", {"vpn_to_path", "login_path"}),
        (218, "src", "private-value", {"vpn_to_path", "login_path"}),
        (223, "dst", "private-value", {"login_path"}),
        (226, "duser", "private-value", {"login_path"}),
        (231, "dst", "private-value", {"login_path", "path_to_shares"}),
        (234, "src", "private-value", {"path_to_shares"}),
        (234, "dpt", "445", {"path_to_shares"}),
        (234, "eventtime", 1752639362, {"path_to_shares"}),
        (2, "duser", "private-value", {"benign"}),
    ],
)
def test_locate_field_loss_or_corruption(
    fixture, tmp_path, monkeypatch, capsys, line, field, bad, failed
):
    row = fixture["events"][line - 1]
    assert field in row["fields"] and row["fields"][field] != bad
    row["fields"][field] = bad
    code, report = score(fixture, tmp_path, monkeypatch, capsys)
    assert code == 1 and report["matched"] == 378
    assert report["problems"] == [{"line": line, "fields": [field]}]
    assert {k for k, v in report["checks"].items() if v["status"] == "fail"} == failed


def test_missing_and_duplicate_do_not_cancel(fixture, tmp_path, monkeypatch, capsys):
    fixture["events"][0] = fixture["events"][-1]
    code, report = score(fixture, tmp_path, monkeypatch, capsys)
    assert code == 1 and report["expected"] == report["observed"] == 379
    assert report["matched"] == 377
    assert report["problems"] == [{"line": 1, "rows": 0}, {"line": 379, "rows": 2}]


def test_consistent_but_wrong_pivot_is_a_regression(fixture, tmp_path, monkeypatch, capsys):
    rows = fixture["events"]
    pivot = rows[230]["fields"]["dst"]
    for row in rows:
        for key in ("src", "dst"):
            if row["fields"].get(key) == pivot:
                row["fields"][key] = "private-value"
    code, report = score(fixture, tmp_path, monkeypatch, capsys)
    assert code == 1 and report["checks"]["path_to_shares"]["failed"] == 68


@pytest.mark.parametrize(
    "change", ["partial", "digest", "revision", "line", "field", "bool", "key", "seed"]
)
def test_unusable_evidence_leaves_checks_unscored(fixture, tmp_path, monkeypatch, capsys, change):
    path = tmp_path / "export.json"
    first = fixture["events"][0]
    if change == "partial":
        fixture["complete"] = False
    if change == "digest":
        fixture["telemetry_sha256"] = "0" * 64
    if change == "revision":
        fixture["parser_revision"] = " "
    if change == "line":
        first["line"] = 380
    if change == "field":
        first["fields"]["control"] = "private-value"
    if change == "bool":
        first["fields"]["eventtime"] = True
    text = json.dumps(fixture)
    if change == "key":
        text = text.replace('"src":', '"src":"private-value","src":', 1)
    path.write_text(text)
    code, report = invoke(
        monkeypatch, capsys, "--export", path, "--seed", 7 if change == "seed" else 1337
    )
    assert code == 2 and report["verdict"] == "inconclusive" and "checks" not in report


def test_existing_directory_is_preserved(tmp_path, monkeypatch, capsys):
    old = Path(tmp_path, "telemetry.cef")
    old.write_bytes(b"preserve")
    code, report = invoke(monkeypatch, capsys, "--prepare", tmp_path)
    assert code == 2 and report["verdict"] == "inconclusive"
    assert old.read_bytes() == b"preserve"


@pytest.mark.parametrize("change", ["entry", "hop", "exit", "order", "truncated"])
def test_a_broken_reference_cannot_grade_its_own_output(tmp_path, monkeypatch, capsys, change):
    from tools import scenario_check

    compose = scenario_check.compose

    def broken_plan(*args, **kwargs):
        plan = compose(*args, **kwargs)
        if change == "entry":
            plan.events[0].extra["tunnelip"] = "10.20.30.200"
        elif change == "hop":
            plan.events[225].src = "10.20.30.200"
        elif change == "exit":
            plan.events[233].src = plan.victim
        elif change == "order":
            plan.events[233].eventtime = plan.events[230].eventtime
        else:
            plan.stages[1].truncated = True
        return plan

    monkeypatch.setattr(scenario_check, "compose", broken_plan)
    root = tmp_path / "invalid"
    code, report = invoke(monkeypatch, capsys, "--prepare", root)
    assert code == 2 and "checks" not in report and not root.exists()


@pytest.mark.parametrize("vendor", VENDORS)
def test_local_parser_must_supply_the_vpn_assignment(vendor, tmp_path, monkeypatch, capsys):
    from tools import scenario_check

    parse = scenario_check.parser.parse_cef_line

    def drop_tunnel(line):
        fields = parse(line)
        for key in ("FTNTFGTtunnelip", "PanOSPrivateIPv4", "office_mode_ip"):
            fields.pop(key, None)
        return fields

    monkeypatch.setattr(scenario_check.parser, "parse_cef_line", drop_tunnel)
    code, report = invoke(monkeypatch, capsys, "--vendor", vendor, "--prepare", tmp_path / vendor)
    assert code == 1
    assert report["checks"]["vpn_to_path"]["failed"] == 96
    assert report["checks"]["path_to_shares"]["status"] == "pass"


@pytest.mark.parametrize("vendor", VENDORS)
def test_staging_pivot_and_both_controls(tmp_path, monkeypatch, capsys, vendor):
    root = tmp_path / vendor
    args = ("--scenario", "SCEN-004", "--vendor", vendor, "--seed", 1337)
    code, report = invoke(monkeypatch, capsys, *args, "--prepare", root)
    assert code == 0 and report["scenario"] == "SCEN-004"
    assert report["matched"] == 565
    assert {k: v["checked"] for k, v in report["checks"].items()} == {
        "staging_to_egress": 292,
        "backup": 33,
        "routine_egress": 240,
    }
    local = json.loads((root / "local.json").read_bytes())
    assert all(type(e["fields"]["out_bytes"]) is int for e in local["events"])
    local["events"].reverse()
    path = tmp_path / "private.json"
    path.write_text(json.dumps(local))
    assert invoke(monkeypatch, capsys, *args, "--export", path)[0] == 0
    assert invoke(monkeypatch, capsys, "--export", path)[0] == 2


def test_staging_local_export_faults_do_not_cancel(tmp_path, monkeypatch, capsys):
    args = ("--scenario", "SCEN-004", "--seed", "1337")
    root = tmp_path / "staging"
    assert invoke(monkeypatch, capsys, *args, "--prepare", root)[0] == 0
    local = json.loads((root / "local.json").read_bytes())
    rows = local["events"]
    # Both sides of the pivot agree on a wrong value. Also replace
    # a backup and corrupt bytes in the other host's transfer.
    sources = {r["fields"]["src"] for r in rows if r["fields"]["dpt"] != 445}
    targets = {r["fields"]["dst"] for r in rows if r["fields"]["dpt"] == 445}
    (pivot,) = targets & sources
    for r in rows:
        fields = r["fields"]
        for key in ("src", "dst"):
            if fields[key] == pivot:
                fields[key] = "private-value"
    backup = [i for i, r in enumerate(rows) if r["fields"]["dst"] in targets - {pivot}]
    rows[backup[0]] = rows[backup[1]]
    routine = next(r for r in rows if r["fields"]["src"] in sources - {pivot})
    routine["fields"]["out_bytes"] = str(routine["fields"]["out_bytes"])
    path = tmp_path / "private.json"
    path.write_text(json.dumps(local))
    code, report = invoke(monkeypatch, capsys, *args, "--export", path)
    assert code == 1 and report["matched"] == 270
    assert {k: v["failed"] for k, v in report["checks"].items()} == {
        "staging_to_egress": 292,
        "backup": 2,
        "routine_egress": 1,
    }


@pytest.mark.parametrize("change", ["time", "pivot", "backup", "routine", "bytes", "truncated"])
def test_reject_broken_staging_reference(change, monkeypatch, capsys, tmp_path):
    from tools import scenario_check

    compose = scenario_check.compose

    def broken_plan(*args, **kwargs):
        plan = compose(*args, **kwargs)
        fanin = [e for e in plan.events if e.dpt == 445]
        transfers = [e for e in plan.events if e.dpt != 445]
        if change == "time":
            transfers[0].eventtime = fanin[-1].eventtime
        elif change == "pivot":
            next(e for e in transfers if e.control == "positive").src = "private-value"
        elif change == "backup":
            next(e for e in fanin if e.control == "negative").dst = plan.victim
        elif change == "routine":
            plan.events.remove(next(e for e in transfers if e.control == "negative"))
            plan.negative_count -= 1
        elif change == "bytes":
            transfers[-1].out_bytes = 1
        else:
            plan.stages[0].truncated = True
        return plan

    monkeypatch.setattr(scenario_check, "compose", broken_plan)
    root = tmp_path / "invalid"
    code, report = invoke(monkeypatch, capsys, "--scenario", "SCEN-004", "--prepare", root)
    assert code == 2 and "checks" not in report and not root.exists()
