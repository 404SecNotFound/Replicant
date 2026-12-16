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
"""Exercise targeted refresh suggestions with real validation packs."""

import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import snapshot

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def generate(root, seed=1337, vendor="fortigate", transport=None, drop=False, **options):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, manifest_dir=str(root / "logs")))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", no_send=True, seed=seed, **options),
        tier="ingest" if transport else "plan",
        ingest_transport=transport or "udp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def change(pack, **updates):
    path = pack / "replay.json"
    recipe = json.loads(path.read_bytes())
    recipe.update(updates)
    path.write_text(json.dumps(recipe))


def run(root, monkeypatch, capsys, now, days=30):
    from tools import refresh_plan

    monkeypatch.setattr(time, "time", lambda: now)
    monkeypatch.setattr(sys, "argv", ["refresh_plan", str(root), "--max-days", str(days)])
    capsys.readouterr()
    code = refresh_plan.main()
    io = capsys.readouterr()
    assert not io.err and "private-value" not in io.out
    data = json.loads(io.out)
    assert data["detection"] == "not_run"
    return code, data


def test_exact_age_and_duplicate_cases(tmp_path, monkeypatch, capsys):
    paths = [generate(tmp_path), generate(tmp_path)]
    generate(tmp_path, vendor="checkpoint")
    other = generate(tmp_path, seed=7)
    now = int(time.time())
    records = snapshot(tmp_path, "fortigate", now, 1)["runs"]
    assert all("transport" not in row for row in records)
    oldest = min(r["ended"] for r in records)
    assert run(tmp_path, monkeypatch, capsys, oldest + 86400, 1)[0] == 0
    hashes = {p: file_digest(p) for p in tmp_path.glob("RUN-*/*")}
    monkeypatch.setattr(Orchestrator, "validate", lambda *a, **k: pytest.fail("executed advice"))
    code, data = run(tmp_path, monkeypatch, capsys, now + 86401, 1)
    assert code == 1 and len(data["refresh"]) == 2 and not data["current"]
    first, second = data["refresh"]
    assert first["history"][0]["run"] == other.name
    assert {r["run"] for r in second["history"]} == {p.name for p in paths}
    assert all(r["stale"] == ["age"] for r in second["history"])
    assert second["argv"] == [
        "replicant",
        "validate",
        "REP-011",
        "--vendor",
        "fortigate",
        "--intensity",
        "low",
        "--seed",
        "1337",
        "--tier",
        "plan",
    ]
    assert hashes == {p: file_digest(p) for p in hashes}


def test_refresh_preserves_loopback_transport_and_shows_drift(tmp_path, monkeypatch, capsys):
    generate(tmp_path)
    for transport in ("udp", "tcp"):
        pack = generate(tmp_path, transport=transport)
        components = json.loads((pack / "replay.json").read_bytes())["component_sha256"]
        del components["receipt"]
        change(pack, component_sha256=components)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 1 and len(data["current"]) == 1
    assert len(data["refresh"]) == 2
    for item, transport in zip(data["refresh"], ("tcp", "udp"), strict=True):
        assert item["argv"][-4:] == ["--tier", "ingest", "--transport", transport]
        assert item["history"][0]["components"] == ["receipt"]
        assert item["history"][0]["stale"] == ["components"]


def test_replacement_keeps_stale_history_without_repeating_work(tmp_path, monkeypatch, capsys):
    # Make the replacement strictly newer even on fast filesystems.
    with monkeypatch.context() as clock:
        previous = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        clock.setattr("replicant.core.orchestrator.now_dubai_iso", lambda: previous)
        stale = generate(tmp_path)
    (stale / "telemetry.cef").write_text("private-value")
    current = generate(tmp_path)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 0 and not data["refresh"]
    (item,) = data["current"]
    assert item["run"] == current.name and "argv" not in item
    assert item["history"][0]["artifacts"] == ["telemetry.cef"]


def test_current_failure_needs_investigation_even_with_an_old_pass(tmp_path, monkeypatch, capsys):
    generate(tmp_path, transport="tcp")
    bad = generate(tmp_path, transport="tcp", drop=True)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 1 and not data["current"] and not data["refresh"]
    (item,) = data["investigate"]
    assert item["run"] == bad.name and item["received"] == "fail_no_events"
    assert "argv" not in item


@pytest.mark.parametrize("case", ["override", "anchor", "future", "manifest", "legacy", "result"])
def test_never_generate_a_command_for_ambiguous_requests(tmp_path, monkeypatch, capsys, case):
    kwargs = {}
    if case == "override":
        kwargs["param_overrides"] = {"logins": 2}
    if case == "anchor":
        kwargs["anchor_epoch"] = 1752586900
    pack = generate(tmp_path, **kwargs)
    if case in ("manifest", "result"):
        path = pack / (case + ".json")
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "legacy":
        path = pack / "replay.json"
        recipe = json.loads(path.read_bytes())
        del recipe["component_sha256"], recipe["artifact_sha256"]
        recipe["schema_version"] = "1.0"
        path.write_text(json.dumps(recipe))
    offset = -60 if case == "future" else 31 * 86400
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()) + offset)
    assert code == 1 and not data["refresh"]
    (item,) = data["review"]
    assert item["run"] == pack.name and item["reason"] and "argv" not in item


def test_empty_invalid_and_unreadable_are_distinct(tmp_path, monkeypatch, capsys):
    now = int(time.time())
    assert run(tmp_path, monkeypatch, capsys, now)[0] == 2
    assert run(tmp_path / "private-value", monkeypatch, capsys, now)[0] == 2
    assert run(tmp_path, monkeypatch, capsys, now, 0)[0] == 2
    pack = generate(tmp_path)
    (pack / "replay.json").write_text('{"seed": 1, "seed": 2}')
    code, data = run(tmp_path, monkeypatch, capsys, now)
    assert code == 1 and data["invalid"] == [pack.name] and not data["refresh"]
