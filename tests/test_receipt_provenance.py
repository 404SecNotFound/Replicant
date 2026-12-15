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
"""Separate reproducible plans from evidence of a particular receiver implementation."""

import hashlib
import json
import time
from pathlib import Path

import pytest

from replicant.cli.app import main
from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.replay import replay_evidence
from replicant.resources import TECHNIQUE_CATALOG
from replicant.transport import syslog
from replicant.validation import receipt, receiver
from tools.coverage_snapshot import snapshot
from tools.regression import Case, Suite, run

CATALOG = load_catalog(TECHNIQUE_CATALOG)
MODULES = {"syslog": syslog, "receiver": receiver, "receipt": receipt}


def validate(root, tier, transport="tcp"):
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(root)))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", seed=7),
        tier=tier,
        ingest_transport=transport,
    )
    return Path(result.evidence_path)


def change_source(module, root, monkeypatch):
    changed = root / "revision.py"
    changed.write_bytes(Path(module.__file__).read_bytes() + b"\n# new revision\n")
    monkeypatch.setattr(module, "__file__", str(changed))


@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("key", MODULES)
def test_drift_only_marks_the_affected_tier(tmp_path, monkeypatch, transport, key):
    plan = validate(tmp_path, "plan")
    ingest = validate(tmp_path, "ingest", transport)
    assert replay_evidence(ingest, CATALOG, Settings()).changed_components == []
    change_source(MODULES[key], tmp_path, monkeypatch)
    result = replay_evidence(ingest, CATALOG, Settings())
    assert result.matches and result.artifacts_match
    assert result.changed_components == [key]
    assert main(["replay", str(ingest)]) == 1
    assert main(["replay", str(plan)]) == 0
    data = snapshot(ingest.parent, "fortigate", int(time.time()), 30)
    assert not data["invalid"]
    assert {r["tier"]: r["stale"] for r in data["runs"]} == {"plan": [], "ingest": ["components"]}


def test_previously_untracked_ingestion_is_stale(tmp_path):
    pack = validate(tmp_path, "ingest")
    recipe = pack / "replay.json"
    data = json.loads(recipe.read_bytes())
    for key in MODULES:
        data["component_sha256"].pop(key, None)
    recipe.write_text(json.dumps(data))
    report = replay_evidence(pack, CATALOG, Settings())
    assert report.matches and report.artifacts_match
    assert report.changed_components == sorted(MODULES)
    assert main(["replay", str(pack)]) == 1


@pytest.mark.parametrize(
    ("tier", "file", "key"),
    [
        ("ingest", "result.json", "tier"),
        ("plan", "result.json", "tier"),
        ("ingest", "manifest.json", "send_stats"),
        ("plan", "manifest.json", "send_stats"),
        ("ingest", "manifest.json", "sends"),
        ("plan", "manifest.json", "seed"),
    ],
)
def test_duplicate_measurement_cannot_select_the_replay_tier(tmp_path, tier, file, key, capsys):
    pack = validate(tmp_path, tier)
    path = pack / file
    token = f'"{key}":'
    assert token in path.read_text()
    initial = "0" if key == "sends" else '"private-value"'
    path.write_text(path.read_text().replace(token, f"{token} {initial}, {token}", 1))
    rehash(pack, path)
    assert main(["replay", str(pack)]) == 3
    output = capsys.readouterr()
    assert "PLAN PASS" not in output.out and "private-value" not in output.out + output.err


def rehash(pack, path):
    recipe = pack / "replay.json"
    data = json.loads(recipe.read_bytes())
    data["artifact_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    recipe.write_text(json.dumps(data))


@pytest.mark.parametrize("tier", ["plan", "ingest"])
def test_tier_must_match_the_manifest(tmp_path, tier):
    pack = validate(tmp_path, tier)
    path = pack / "result.json"
    data = json.loads(path.read_bytes())
    data["tier"] = "ingest" if tier == "plan" else "plan"
    path.write_text(json.dumps(data))
    rehash(pack, path)
    assert main(["replay", str(pack)]) == 3


def test_baseline_only_flags_the_case_that_used_the_changed_source(tmp_path, monkeypatch):
    suite = Suite(
        version=1,
        cases=[
            Case(
                id=tier, technique="REP-011", vendor="fortigate", intensity="low", seed=7, tier=tier
            )
            for tier in ("plan", "ingest")
        ],
    )
    assert run(suite, tmp_path / "old") == 0
    change_source(receipt, tmp_path, monkeypatch)
    current = tmp_path / "current"
    assert run(suite, current, tmp_path / "old" / "results.json") == 1
    plan, ingest = json.loads((current / "results.json").read_bytes())["results"]
    assert plan["status"] == ingest["verdict"] == "pass"
    assert ingest["differences"] == ["baseline component receipt changed"]
    assert "baseline component receipt changed" in (current / "junit.xml").read_text()


@pytest.mark.parametrize("name", ["replay.json", "result.json", "manifest.json"])
def test_unreadable_metadata_returns_a_usage_error(tmp_path, name, capsys):
    pack = validate(tmp_path, "plan")
    path = pack / name
    path.write_text('{"unreadable":' + "[" * 20000 + "0" + "]" * 20000 + "," + path.read_text()[1:])
    if name != "replay.json":
        rehash(pack, path)
    assert main(["replay", str(pack)]) == 3
    assert "PLAN PASS" not in capsys.readouterr().out
