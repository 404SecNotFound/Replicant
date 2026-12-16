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
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tools import regression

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
    # Make the replacement strictly newer even on fast filesystems.
    with monkeypatch.context() as clock:
        previous = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        clock.setattr("replicant.core.orchestrator.now_dubai_iso", lambda: previous)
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


def test_export_runs_only_the_next_missing_check(tmp_path, monkeypatch, capsys):
    evidence = tmp_path / "inventory"
    evidence.mkdir()
    for tier in ("plan", "ingest", "complete"):
        path = tmp_path / f"{tier}.yaml"
        code, d = run(
            evidence,
            monkeypatch,
            capsys,
            "--focus",
            "TA0009",
            "--only-focus",
            "--write-suite",
            str(path),
        )
        assert code == 0 and d["detection"] == "not_run"
        if tier == "complete":
            assert not path.exists() and d["suite"]["status"] == "empty"
            assert d["totals"]["current"] == 1
            break
        assert d["suite"]["status"] == "written" and d["suite"]["cases"] == 1
        suite = regression.Suite.model_validate(yaml.safe_load(path.read_bytes()))
        (case,) = suite.cases
        assert (case.technique, case.tier, case.vendor) == ("REP-054", tier, "fortigate")
        assert case.intensity == "low" and case.seed == 1337
        result = tmp_path / tier
        assert regression.run(suite, result) == 0
        (pack,) = [p for p in (result / "evidence").iterdir() if p.is_dir()]
        pack.rename(evidence / pack.name)


def test_export_respects_filters_order_and_budget(tmp_path, monkeypatch, capsys):
    path = tmp_path / "cases.yaml"
    code, d = run(
        tmp_path,
        monkeypatch,
        capsys,
        "--vendor",
        "checkpoint",
        "--intensity",
        "medium",
        "--seed",
        "42",
        "--focus",
        "TA0009",
        "--limit",
        "2",
        "--write-suite",
        str(path),
    )
    assert code == 0 and d["suite"]["remaining"] == len(CATALOG.techniques) - 2
    cases = yaml.safe_load(path.read_bytes())["cases"]
    assert [c["technique"] for c in cases] == ["REP-054", "REP-001"]
    assert all(
        c["vendor"] == "checkpoint" and c["seed"] == 42 and c["intensity"] == "medium"
        for c in cases
    )
    assert not list(tmp_path.glob("RUN-*"))


def test_failed_stale_and_complete_are_not_retried(tmp_path, monkeypatch, capsys):
    generate(tmp_path, transport="tcp", drop=True)
    (generate(tmp_path, "REP-001") / "REPORT.md").write_text("private-value")
    generate(tmp_path, "REP-018", transport="tcp")
    generate(tmp_path, "REP-002")
    path = tmp_path / "suite.yaml"
    code, d = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path))
    cases = yaml.safe_load(path.read_bytes())["cases"]
    assert code == 0 and d["totals"]["failed"] == d["totals"]["stale"] == 1
    assert not {"REP-001", "REP-011", "REP-018"}.intersection(c["technique"] for c in cases)
    assert [(c["technique"], c["tier"]) for c in cases if c["tier"] == "ingest"] == [
        ("REP-002", "ingest")
    ]
    assert "RUN-" not in path.read_text()


def test_withhold_suite_for_invalid_inventory(tmp_path, monkeypatch, capsys):
    bad = generate(tmp_path)
    (bad / "manifest.json").write_text("{}")
    path = tmp_path / "new.yaml"
    code, d = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path))
    assert code == 1 and d["invalid"] == [bad.name] and d["suite"]["status"] == "withheld"
    assert not path.exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--transport", "udp"),
        ("--limit", "0"),
        ("--only-focus",),
        ("--only-focus", "--focus", "T9999"),
    ],
)
def test_unsafe_export_scope(tmp_path, monkeypatch, capsys, args):
    path = tmp_path / "new.yaml"
    code, d = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path), *args)
    assert code == 2 and d["verdict"] == "inconclusive" and not path.exists()


def test_existing_suite_is_preserved(tmp_path, monkeypatch, capsys):
    path = tmp_path / "private-value"
    path.write_text("earlier suite")
    code, d = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path))
    assert code == 2 and d["verdict"] == "inconclusive" and path.read_text() == "earlier suite"


@pytest.mark.parametrize("args", [("--only-focus",), ("--limit", "1")])
def test_export_options_need_a_destination(tmp_path, monkeypatch, capsys, args):
    code, data = run(tmp_path, monkeypatch, capsys, *args)
    assert code == 2 and data["verdict"] == "inconclusive"


def test_suite_cannot_be_written_inside_a_pack(tmp_path, monkeypatch, capsys):
    path = generate(tmp_path) / "suite.yaml"
    code, _ = run(tmp_path, monkeypatch, capsys, "--write-suite", str(path))
    assert code == 2 and not path.exists()
