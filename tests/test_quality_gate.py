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


def run(packet, monkeypatch, capsys, *flags):
    from tools.quality_gate import main

    monkeypatch.setattr(sys, "argv", ["quality_gate", str(packet), *flags])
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


def test_catalog_receipt_command_uses_only_tcp_cases(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sys, "argv", ["regression", "--catalog-receipts", "--out", str(tmp_path / "new")]
    )
    seen = []

    def collect(suite, directory, baseline, *, case_ids):
        assert case_ids is None
        seen.extend(suite.cases)
        return 0

    monkeypatch.setattr(regression, "run", collect)
    assert regression.main() == 0
    original = regression.catalog_suite(load_catalog(TECHNIQUE_CATALOG))
    assert seen == [
        case.model_copy(update={"tier": "ingest", "transport": "tcp"}) for case in original.cases
    ]


def test_full_receipts_are_required_on_schedule_and_dispatch_only():
    workflow = yaml.load(
        (ROOT / ".github/workflows/offline-regression.yml").read_text(), Loader=yaml.BaseLoader
    )
    steps = workflow["jobs"]["regression"]["steps"]
    step = next(s for s in steps if "--catalog-receipts" in s.get("run", ""))
    assert (
        step["if"] == "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    )
    assert "continue-on-error" not in step
    commands = step["run"]
    assert "set -o pipefail" in commands
    assert commands.index(
        "tools.regression --catalog-receipts --out out/receipts"
    ) < commands.index("tools.quality_gate out --require-receipts")
    assert steps.index(step) < len(steps) - 1


@pytest.fixture
def summaries(packet):
    """Model receipt summaries with the plan rows and the smoke transport hashes.

    Exercise the reader without transmitting the full catalog in each unit test.
    """
    plan = json.loads((packet / "catalog/results.json").read_text())
    smoke = json.loads((packet / "smoke/results.json").read_text())
    fingerprints = smoke["results"][0]["component_sha256"]
    for i, row in enumerate(plan["results"]):
        row["case"]["tier"] = "ingest"
        row["run_id"] = f"RUN-20261201T123400Z-{i:06x}"
        row["dimensions"]["delivery"] = "pass"
        for name in ["receiver", "syslog", "receipt"]:
            row["component_sha256"][name] = fingerprints[name]
    suite = regression.Suite(
        version=1, cases=[regression.Case.model_validate(r["case"]) for r in plan["results"]]
    )
    plan["suite_sha256"] = regression._suite_digest(suite)
    path = packet / "receipts/results.json"
    path.parent.mkdir()
    path.write_text(json.dumps(plan))
    return packet


def test_full_receipt_summary_must_match_every_reviewed_plan(summaries, monkeypatch, capsys):
    code, d = run(summaries, monkeypatch, capsys, "--require-receipts")
    assert code == 0 and d["verdict"] == "pass", d
    assert d["cases"]["receipts"] == d["cases"]["catalog"]
    assert d["receipt_events"] == sum(
        row["events"]
        for row in json.loads((summaries / "catalog/results.json").read_text())["results"]
    )
    assert len(d["results_sha256"]["receipts"]) == 64


def test_no_fallback_to_smoke_receipts(packet, monkeypatch, capsys):
    code, d = run(packet, monkeypatch, capsys, "--require-receipts")
    assert code == 2 and d["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("missing", 2),
        ("plan_only", 2),
        ("unmeasured", 2),
        ("reuse", 2),
        ("wrong_scope", 2),
        ("hash", 1),
        ("count", 1),
        ("contract", 1),
        ("receipt", 1),
        ("rule", 1),
        ("control", 1),
    ],
)
def test_bad_catalog_receipt_blocks_even_with_clean_smoke(
    summaries, monkeypatch, capsys, change, code
):
    path = summaries / "receipts/results.json"
    data = json.loads(path.read_text())
    row = data["results"][-1]
    if change == "missing":
        data["results"].pop()
    elif change == "plan_only":
        data = json.loads((summaries / "catalog/results.json").read_text())
    elif change == "unmeasured":
        row["dimensions"]["delivery"] = "not_run"
    elif change == "reuse":
        row["run_id"] = json.loads((summaries / "catalog/results.json").read_text())["results"][0][
            "run_id"
        ]
    elif change == "wrong_scope":
        row["case"]["seed"] += 1
    elif change == "hash":
        row["plan_sha256"] = "0" * 64
    elif change == "count":
        row["events"] += 1
    elif change in ("contract", "receipt"):
        row["component_sha256"][change] = "0" * 64
    elif change == "rule":
        row["rule_id"] = "private-value"
    else:
        data["results"][0]["dimensions"]["negative_control"] = "not_run"
    path.write_text(json.dumps(data))
    actual, d = run(summaries, monkeypatch, capsys, "--require-receipts")
    assert actual == code and d["verdict"] == ("blocked" if code == 1 else "inconclusive")
    if code == 1:
        assert d["differences"]


@pytest.mark.parametrize(
    "suite,case,component",
    [
        ("smoke", "cadence", "parser"),
        ("smoke", "cp-session", "renderer"),
        ("smoke", "pan-session", "receiver"),
        ("smoke", "grouped-ports", "contract"),
        ("catalog", "REP-011-paloalto", "technique"),
        ("catalog", "REP-001-checkpoint", "engine"),
        ("catalog", "REP-024-fortigate", "synthetic_roles"),
        ("catalog", "REP-054-checkpoint", "role_checks"),
    ],
)
def test_checkout_component_drift_blocks_clean_plans(
    packet, monkeypatch, capsys, suite, case, component
):
    path = packet / suite / "results.json"
    report = json.loads(path.read_bytes())
    row = next(r for r in report["results"] if r["case"]["id"] == case)
    assert component in row["component_sha256"]
    row["component_sha256"][component] = "1" * 64
    path.write_text(json.dumps(report))
    code, result = run(packet, monkeypatch, capsys)
    assert code == 1 and result["verdict"] == "blocked"
    assert result["differences"] == [f"{suite}/{case} checkout component changed: {component}"]


@pytest.mark.parametrize("change", ["parser", "receipt", "rule_id"])
def test_consistent_but_old_catalog_receipts_cannot_pass(summaries, monkeypatch, capsys, change):
    # Make all the relevant rows agree with each other but differ from this checkout.
    for suite in ("catalog", "smoke", "receipts"):
        path = summaries / suite / "results.json"
        report = json.loads(path.read_bytes())
        for row in report["results"]:
            if change == "rule_id":
                row["rule_id"] = "private-value"
            elif change in row["component_sha256"]:
                row["component_sha256"][change] = "2" * 64
        path.write_text(json.dumps(report))
    code, result = run(summaries, monkeypatch, capsys, "--require-receipts")
    assert code == 1 and result["verdict"] == "blocked"
    affected = {s.split("/")[0] for s in result["differences"]}
    assert affected == (
        {"smoke", "receipts"} if change == "receipt" else {"smoke", "catalog", "receipts"}
    )


@pytest.mark.parametrize("fault", ["unknown", "missing_role", "transport_on_plan"])
def test_checkout_component_set_is_exact_and_labels_are_private(packet, monkeypatch, capsys, fault):
    path = packet / "catalog/results.json"
    report = json.loads(path.read_bytes())
    row = next(r for r in report["results"] if r["case"]["id"] == "REP-054-checkpoint")
    components = row["component_sha256"]
    if fault == "missing_role":
        del components["synthetic_roles"]
    else:
        components["private_label" if fault == "unknown" else "syslog"] = "0" * 64
    path.write_text(json.dumps(report))
    code, result = run(packet, monkeypatch, capsys)
    assert code == 1 and len(result["differences"]) == 1
    assert result["differences"][0].startswith("catalog/REP-054-checkpoint ")
    assert "private_label" not in json.dumps(result)


def test_reused_run_between_smoke_and_catalog_is_inconclusive_without_receipts(
    packet, monkeypatch, capsys
):
    path = packet / "catalog/results.json"
    report = json.loads(path.read_bytes())
    smoke = json.loads((packet / "smoke/results.json").read_bytes())
    report["results"][0]["run_id"] = smoke["results"][0]["run_id"]
    path.write_text(json.dumps(report))
    code, result = run(packet, monkeypatch, capsys)
    assert code == 2 and result["verdict"] == "inconclusive"
