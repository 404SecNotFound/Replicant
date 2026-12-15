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
"""Prioritize offline evidence with exact ATT&CK mappings and reproducible controls."""

import json
import sys
import time
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def generate(root, technique="REP-011", transport=None, drop=False, **options):
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(root / "logs")))
    request = dict(technique_id=technique, seed=1337, intensity="low", no_send=True)
    result = orch.validate(
        RunRequest(**(request | options)),
        tier="ingest" if transport else "plan",
        ingest_transport=transport or "udp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def run(root, monkeypatch, capsys, *args):
    from tools.attack_gaps import main

    monkeypatch.setattr(sys, "argv", ["attack_gaps", str(root), *args])
    capsys.readouterr()
    code = main()
    stream = capsys.readouterr()
    assert not stream.err and "private-value" not in stream.out
    return code, json.loads(stream.out)


def test_all_entries_once_and_explicit_unmapped_focus(tmp_path, monkeypatch, capsys):
    code, d = run(
        tmp_path,
        monkeypatch,
        capsys,
        "--focus",
        "TA0009",
        "--focus",
        "T1074.002",
        "--focus",
        "T9999",
    )
    assert code == 0 and d["detection"] == "not_run" and d["unmapped"] == ["T9999"]
    assert d["totals"] == {"missing_plan": len(CATALOG.techniques)}
    assert (
        len(d["entries"]) == len({r["technique"] for r in d["entries"]}) == len(CATALOG.techniques)
    )
    first = d["entries"][0]
    assert first["technique"] == "REP-054"
    assert first["focus"] == ["T1074.002", "TA0009"]
    assert d["tactics"]["TA0009"] == {"missing_plan": 1}
    assert len(d["techniques"]["T1046"]) > 1
    assert "REP-022" in d["techniques"]["T1041"]
    assert sum(sum(counts.values()) for counts in d["tactics"].values()) > len(d["entries"])


def test_profile_field_gaps_and_parser_only_are_separate(tmp_path, monkeypatch, capsys):
    _, data = run(tmp_path, monkeypatch, capsys, "--vendor", "checkpoint", "--focus", "T1071")
    rows = {r["technique"]: r for r in data["entries"]}
    assert rows["REP-001"]["field_gaps"]["traffic:forward"] == ["externalId"]
    assert "duser" in rows["REP-018"]["field_gaps"]["traffic:forward"]
    assert "dst" in rows["REP-018"]["field_gaps"]["event:vpn"]
    assert rows["REP-016"]["transferability"] == "parser-only" and rows["REP-016"]["limitation"]
    assert not rows["REP-016"]["focus"]


def test_newer_plan_cannot_erase_receipt_failure(tmp_path, monkeypatch, capsys):
    failed = generate(tmp_path, transport="tcp", drop=True)
    generate(tmp_path)
    stale = generate(tmp_path, "REP-001")
    (stale / "REPORT.md").write_text("private-value")
    generate(tmp_path, "REP-018")
    _, data = run(tmp_path, monkeypatch, capsys, "--focus", "TA0009")
    first, second, third = data["entries"][:3]
    assert first["priority"] == "failed" and first["receipt"]["run"] == failed.name
    assert first["receipt"]["status"] == "fail_no_events"
    assert second["priority"] == "stale" and second["plan"]["reasons"] == ["artifacts"]
    assert third["technique"] == "REP-054" and third["priority"] == "missing_plan"
    assert data["totals"]["missing_receipt"] == 1


@pytest.mark.parametrize("transport", ["tcp", "udp"])
def test_local_receipt_contains_a_plan_but_does_not_measure_detection(
    tmp_path, monkeypatch, capsys, transport
):
    generate(tmp_path, transport=transport)
    _, data = run(tmp_path, monkeypatch, capsys, "--transport", transport)
    row = data["entries"][-1]
    assert row["priority"] == "current" and row["technique"] == "REP-011"
    assert row["plan"]["status"] == row["receipt"]["status"] == "pass"
    assert row["transferability"] == "parser-only"
    _, other = run(
        tmp_path, monkeypatch, capsys, "--transport", "tcp" if transport == "udp" else "udp"
    )
    assert other["totals"] == {"missing_plan": len(CATALOG.techniques)}


def test_custom_requests_and_different_profiles_do_not_cover_a_preset(
    tmp_path, monkeypatch, capsys
):
    generate(tmp_path, seed=7)
    generate(tmp_path, intensity="medium")
    generate(tmp_path, param_overrides={"logins": 2})
    generate(tmp_path, anchor_epoch=1752586900)
    _, data = run(tmp_path, monkeypatch, capsys)
    assert data["totals"] == {"missing_plan": len(CATALOG.techniques)}
    assert len(data["outside_scope"]) == 4
    _, other = run(tmp_path, monkeypatch, capsys, "--vendor", "paloalto")
    assert not other["outside_scope"] and "current" not in other["totals"]


def test_age_recovery_and_invalid_pack(tmp_path, monkeypatch, capsys):
    old = generate(tmp_path)
    now = int(time.time())
    # Manifest completion uses the real UTC clock. Keep the simulated date
    # confined to expiry so later packs cannot appear to be from the future.
    with monkeypatch.context() as clock:
        clock.setattr(time, "time", lambda: now + 31 * 86400)
        _, expired = run(tmp_path, clock, capsys)
    assert expired["entries"][0]["plan"]["reasons"] == ["age"]
    (old / "REPORT.md").write_text("stale")
    current = generate(tmp_path)
    invalid = generate(tmp_path)
    (invalid / "result.json").write_text('{"private-value":1,"private-value":2}')
    code, report = run(tmp_path, monkeypatch, capsys)
    assert code == 1 and report["invalid"] == [invalid.name]
    row = report["entries"][-1]
    assert row["priority"] == "missing_receipt" and row["plan"]["run"] == current.name


@pytest.mark.parametrize("arg", ["--max-days", "--seed", "--focus"])
def test_invalid_scope_never_looks_like_an_empty_backlog(tmp_path, monkeypatch, capsys, arg):
    code, report = run(tmp_path, monkeypatch, capsys, arg, "-1")
    assert code == 2 and "entries" not in report
