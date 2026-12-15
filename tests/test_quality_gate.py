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
"""A passing local verdict alone must not satisfy the offline CI gate."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools import regression, specificity

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    root = tmp_path_factory.mktemp("quality")
    suite = regression.Suite.model_validate(
        yaml.safe_load((ROOT / "tools/regression.yaml").read_bytes())
    )
    assert regression.run(suite, root / "smoke") == 0
    catalog = load_catalog(TECHNIQUE_CATALOG)
    assert regression.run(regression.catalog_suite(catalog), root / "catalog") == 0
    cadence = root / "cadence"
    cadence.mkdir()
    data, truth, expected = specificity._fixture(1337)
    (cadence / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(cadence, data, truth, expected)
    return root


@pytest.fixture
def packet(evidence, tmp_path):
    for item in [
        "catalog/results.json",
        "smoke/results.json",
        "cadence/reference.json",
        "cadence/unchanged.json",
    ]:
        path = tmp_path / item
        path.parent.mkdir(exist_ok=True)
        path.write_bytes((evidence / item).read_bytes())
    return tmp_path


def run(packet, monkeypatch, capsys):
    from tools.quality_gate import main

    monkeypatch.setattr(sys, "argv", ["quality_gate", str(packet)])
    capsys.readouterr()
    code = main()
    io = capsys.readouterr()
    assert not io.err and "private-value" not in io.out and "10.20." not in io.out
    report = json.loads(io.out)
    assert report["detection"] == "not_run"
    return code, report


def test_gate_covers_catalog_smoke_and_alert_limits(packet, monkeypatch, capsys):
    code, d = run(packet, monkeypatch, capsys)
    assert code == 0 and d["verdict"] == "pass" and d["differences"] == [], d
    assert d["cases"] == {
        "smoke": 7,
        "catalog": 3 * len(load_catalog(TECHNIQUE_CATALOG).techniques),
    }
    assert d["alerts"]["missed_positives"]["maximum"] == 0
    assert d["alerts"]["false_alerts"] == dict(observed=6, maximum=6, passed=True)


def test_cross_runtime_plan_digest_is_not_a_fallback(packet, monkeypatch, capsys):
    path = packet / "catalog/results.json"
    data = json.loads(path.read_bytes())
    other = (
        "e3c9152213112a2516c0d98feddff3e2d1f41828ac0098c7ff5eb6588de5bbbb"
        if sys.version_info[:2] == (3, 11)
        else "f77191fde37c447f917bbb6983387616824cd8e23fccdc2f2dc4f8ab929eeb8e"
    )
    for row in data["results"]:
        if row["case"]["technique"] == "REP-023":
            assert row["plan_sha256"] != other
            row["plan_sha256"] = other
    path.write_text(json.dumps(data))
    code, report = run(packet, monkeypatch, capsys)
    assert code == 1
    assert len(report["differences"]) == 3
    assert all("REP-023" in message for message in report["differences"])


@pytest.mark.parametrize(
    "fault", ["hash", "count", "checks", "rows", "missing", "weaken", "receipt", "duplicate"]
)
def test_mutated_passing_summary_is_not_green(packet, monkeypatch, capsys, fault):
    path = (
        packet / ("smoke" if fault in ("rows", "weaken", "receipt") else "catalog") / "results.json"
    )
    data = json.loads(path.read_bytes())
    rows = data["results"]
    if fault == "hash":
        rows[0]["plan_sha256"] = "f" * 64
    elif fault == "count":
        rows[0]["events"] -= 1
    elif fault == "checks":
        rows[0]["dimensions"]["control_separated"] = "not_run"
    elif fault == "rows":
        rows[-1]["field_coverage"]["event:vpn/FTNTFGTtunnelip"]["checked"] = 1
    elif fault == "missing":
        rows.pop()
    elif fault == "weaken":
        rows[0]["case"]["require_checks"] = []
    elif fault == "receipt":
        del rows[0]["component_sha256"]["receipt"]
    text = json.dumps(data)
    path.write_text('{"errors":"private-value",' + text[1:] if fault == "duplicate" else text)
    code, d = run(packet, monkeypatch, capsys)
    if fault in ("missing", "weaken", "duplicate"):
        assert code == 2 and d["verdict"] == "inconclusive"
    else:
        assert code == 1 and d["differences"]


@pytest.mark.parametrize(("fixture", "code"), [("noisy", 1), ("missed", 1), ("incomplete", 2)])
def test_check_raw_rule_exports_instead_of_an_exercise_verdict(
    packet, evidence, monkeypatch, capsys, fixture, code
):
    (packet / "cadence/unchanged.json").write_bytes(
        (evidence / "cadence" / (fixture + ".json")).read_bytes()
    )
    (packet / "cadence/exercise.json").write_text('{"status":"pass"}')
    actual, d = run(packet, monkeypatch, capsys)
    assert actual == code and d["verdict"] == ("blocked" if code == 1 else "inconclusive")


def test_pull_requests_run_the_gate_and_retain_evidence_on_failure():
    workflow = yaml.load(
        (ROOT / ".github/workflows/offline-regression.yml").read_text(), Loader=yaml.BaseLoader
    )
    assert workflow["permissions"] == {"contents": "read"}
    paths = workflow["on"]["pull_request"]["paths"]
    assert "tools/**" in paths and "tests/**" in paths and "replicant/**" in paths
    steps = workflow["jobs"]["regression"]["steps"]
    catalog = next(s for s in steps if "tools.regression --catalog" in s.get("run", ""))
    gate = next(s for s in steps if "python -m tools.quality_gate out" in s.get("run", ""))
    assert not any(k in step for step in (catalog, gate) for k in ("if", "continue-on-error"))
    assert "set -o pipefail" in gate["run"]
    assert steps.index(catalog) < steps.index(gate) < len(steps) - 1
    assert steps[-1]["if"] == "always()" and steps[-1]["with"]["path"] == "out/"
