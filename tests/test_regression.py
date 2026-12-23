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
"""Exercise the checkout runner with real plan evidence and failed expectations."""

import hashlib
import json
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
import yaml
from pydantic import ValidationError

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.regression import Case, Suite, catalog_suite, main, run

CASE = dict(
    id="paired",
    technique="REP-001",
    vendor="fortigate",
    tier="plan",
    seed=1337,
    intensity="low",
    expected_events=98,
)


def test_diffs_do_not_hide_other_results(tmp_path):
    cases = [
        Case.model_validate(CASE),
        Case.model_validate({**CASE, "id": "count", "expected_events": 99}),
        Case.model_validate({**CASE, "id": "mapping", "require_fields": ["missing_native_field"]}),
        Case.model_validate({**CASE, "id": "axis", "require_checks": ["nonexistent"]}),
    ]
    out = tmp_path / "out"
    assert run(Suite(version=1, cases=cases), out) == 1
    results = json.loads((out / "results.json").read_text())["results"]
    assert [r["status"] for r in results] == ["pass", "fail", "fail", "fail"]
    assert "99, observed 98" in results[1]["differences"][0]
    assert "line 1 missing" in results[2]["differences"][0]
    assert "unmeasured" in results[3]["differences"][0]
    assert (out / results[1]["evidence"] / "REPORT.md").is_file()
    suite = ET.parse(out / "junit.xml").getroot()
    assert suite.get("failures") == "3"
    assert len(suite.findall("testcase/failure")) == 3
    with pytest.raises(FileExistsError):
        run(Suite(version=1, cases=cases), out)


@pytest.mark.parametrize(
    "change",
    [
        {"vendor": "typo"},
        {"technique": "REP-999"},
        {"tier": "detect"},
        {"seed": True},
        {"collector": "localhost"},
        {"controls": "positive"},
        {"id": "../x"},
    ],
)
def test_misspelled_or_live_options_are_rejected(change):
    with pytest.raises(ValidationError):
        Suite.model_validate(dict(version=1, cases=[{**CASE, **change}]))


def test_presets_are_nonempty_and_unique():
    catalog = load_catalog(TECHNIQUE_CATALOG)
    cases = catalog_suite(catalog).cases
    assert len(cases) == len(VENDORS) * len(catalog.techniques)
    suite = Suite.model_validate(yaml.safe_load(Path("tools/regression.yaml").read_bytes()))
    assert {c.vendor for c in suite.cases if c.tier == "ingest"} == set(VENDORS)
    with pytest.raises(ValidationError):
        Suite.model_validate(dict(version=1, cases=[CASE, CASE]))


def test_infrastructure_error_is_visible(tmp_path, monkeypatch):
    def broken(*args):
        raise OSError("disk full")

    monkeypatch.setattr("tools.regression._case", broken)
    out = tmp_path / "results"
    assert run(Suite.model_validate(dict(version=1, cases=[CASE])), out) == 2
    assert "disk full" in (out / "junit.xml").read_text()
    assert json.loads((out / "results.json").read_text())["errors"] == 1


@pytest.fixture
def baseline(tmp_path):
    suite = Suite.model_validate(
        dict(version=1, cases=[CASE, {**CASE, "id": "other", "seed": 1338}])
    )
    root = tmp_path / "reference"
    assert run(suite, root) == 0
    return suite, root / "results.json"


def rerun(tmp_path, monkeypatch, suite, baseline):
    path = tmp_path / "suite.yaml"
    path.write_text(yaml.safe_dump(suite.model_dump()))
    out = tmp_path / "candidate"
    monkeypatch.setattr(
        sys,
        "argv",
        ["regression", "--suite", str(path), "--baseline", str(baseline), "--out", str(out)],
    )
    return main(), out


def test_reviewed_baseline_follows_case_ids_across_reordering(tmp_path, monkeypatch, baseline):
    suite, path = baseline
    frozen = path.read_bytes()
    suite.cases.reverse()
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 0
    data = json.loads((out / "results.json").read_bytes())
    assert data["baseline_sha256"] == hashlib.sha256(frozen).hexdigest()
    refs = json.loads(frozen)["results"][::-1]
    for row, original in zip(data["results"], refs, strict=True):
        assert row["baseline_run_id"] == original["run_id"] != row["run_id"]
        assert row["status"] == "pass" and not row["differences"]
    assert path.read_bytes() == frozen


def test_equal_counts_and_local_pass_still_report_baseline_drift(tmp_path, monkeypatch, baseline):
    suite, path = baseline
    original = json.loads(path.read_bytes())
    row = original["results"][0]
    row["plan_sha256"] = "a" * 64
    row["component_sha256"]["parser"] = "b" * 64
    row["dimensions"]["control_separated"] = "not_run"
    row["dimensions"]["negative_control"] = "not_run"
    row["rule_id"] = "prior"
    path.write_text(json.dumps(original))
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 1
    result = json.loads((out / "results.json").read_bytes())
    changed, clean = result["results"]
    assert changed["events"] == row["events"]
    assert changed["verdict"] == "pass" and changed["status"] == "fail"
    assert clean["status"] == "pass" and result["failures"] == 1
    assert (out / changed["evidence"] / "REPORT.md").is_file()
    failure = ET.parse(out / "junit.xml").find("testcase/failure")
    assert failure.text == "\n".join(changed["differences"])
    for detail in (
        "plan_sha256",
        "component parser",
        "dimension control_separated",
        "not_run -> pass",
        "rule_id",
    ):
        assert detail in failure.text


@pytest.mark.parametrize("problem", ["missing", "extra", "change_seed", "change_checks"])
def test_baseline_requires_the_same_resolved_cases(
    tmp_path, monkeypatch, baseline, problem, capsys
):
    suite, path = baseline
    if problem == "missing":
        suite.cases.pop()
    if problem == "extra":
        suite.cases.append(Case.model_validate({**CASE, "id": "new_case"}))
    if problem == "change_seed":
        suite.cases[0].seed += 1
    if problem == "change_checks":
        suite.cases[0].require_checks = ["axis:cadence"]
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 3 and not out.exists()
    assert {
        "missing": "removed other",
        "extra": "added new_case",
        "change_seed": "paired changed seed",
        "change_checks": "paired changed require_checks",
    }[problem] in capsys.readouterr().err


@pytest.mark.parametrize(
    "problem",
    [
        "failed",
        "error",
        "schema",
        "duplicate",
        "bad_hash",
        "missing_parser",
        "detection",
        "wrong_suite",
        "duplicate_key",
        "no_file",
    ],
)
def test_incomplete_or_invalid_baselines_never_run(
    tmp_path, monkeypatch, capsys, baseline, problem
):
    suite, path = baseline
    data = json.loads(path.read_bytes())
    row = data["results"][0]
    if problem == "failed":
        row["status"] = "fail"
    if problem == "error":
        data["errors"] = 1
    if problem == "schema":
        data["schema"] = 2
    if problem == "duplicate":
        data["results"][1]["run_id"] = row["run_id"]
    if problem == "bad_hash":
        row["plan_sha256"] = "private-invalid-hash"
    if problem == "missing_parser":
        del row["component_sha256"]["parser"]
    if problem == "detection":
        row["dimensions"]["detection"] = "pass"
    if problem == "wrong_suite":
        data["suite_sha256"] = "a" * 64
    raw = json.dumps(data)
    if problem == "duplicate_key":
        raw = raw.replace('"schema": 1', '"schema": 2, "schema": 1')
    path.write_text(raw)
    if problem == "no_file":
        path = path.with_name("missing.json")
    monkeypatch.setattr("tools.regression._case", lambda *_: pytest.fail("should not run"))
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 3 and not out.exists()
    err = capsys.readouterr().err
    assert "baseline" in err.lower() and "private-invalid-hash" not in err


@pytest.mark.parametrize(
    "change",
    [
        "cases: []\n",
        "version: 2\n",
        "  require_fields: [missing_key]\n",
        '  "require_checks": [missing_check]\n',
        "  expected_events: 99\n",
        "  seed: 1338\n",
        "  <<: {vendor: checkpoint}\n",
        "boolean version",
    ],
)
def test_ambiguous_suite_cannot_drop_expectations(tmp_path, monkeypatch, capsys, change):
    raw = yaml.safe_dump(
        dict(version=1, cases=[{**CASE, "require_fields": ["src"], "require_checks": []}]),
        sort_keys=False,
    )
    if change == "boolean version":
        raw = raw.replace("version: 1", "version: true")
    elif change.startswith("  "):
        raw = raw.replace("  technique:", change + "  technique:")
    else:
        raw = change + raw
    path = tmp_path / "cases.yaml"
    path.write_text(raw)
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["regression", "--suite", str(path), "--out", str(out)])
    assert main() == 3
    assert not out.exists()
    error = capsys.readouterr().err
    if change != "boolean version":
        assert "duplicate" in error and "line" in error


@pytest.fixture
def path_baseline(tmp_path):
    case = {
        **CASE,
        "technique": "REP-018",
        "expected_events": 10,
        "require_fields": ["src", "event:vpn/duser", "traffic:forward/dst", "traffic:forward/dpt"],
    }
    suite = Suite.model_validate(dict(version=1, cases=[case]))
    root = tmp_path / "reference"
    assert run(suite, root) == 0
    return suite, root / "results.json"


@pytest.mark.parametrize(
    "defect",
    [
        "missing_map",
        "missing_key",
        "extra",
        "zero",
        "boolean",
        "missing_row",
        "partial",
        "different_family_counts",
        "too_many",
        "first_missing_line",
    ],
)
def test_baseline_requires_complete_field_measurements(
    tmp_path, monkeypatch, capsys, path_baseline, defect
):
    suite, path = path_baseline
    data = json.loads(path.read_bytes())
    row = data["results"][0]
    fields = row["field_coverage"]
    vpn = fields["event:vpn/duser"]
    if defect == "missing_map":
        del row["field_coverage"]
    if defect == "missing_key":
        del fields["event:vpn/duser"]
    if defect == "extra":
        fields["other"] = vpn
    if defect == "zero":
        vpn["checked"] = 0
    if defect == "boolean":
        vpn["checked"] = True
    if defect == "missing_row":
        vpn["missing"] = 1
    if defect == "partial":
        fields["src"]["checked"] = 9
    if defect == "different_family_counts":
        fields["traffic:forward/dpt"]["checked"] -= 1
    if defect == "too_many":
        vpn["checked"] = 8
    if defect == "first_missing_line":
        vpn["first_missing_line"] = 1
    path.write_text(json.dumps(data))
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 3 and not out.exists()
    assert "baseline" in capsys.readouterr().err


def test_report_changed_family_counts_even_when_total_and_hashes_agree(
    tmp_path, monkeypatch, path_baseline
):
    suite, path = path_baseline
    data = json.loads(path.read_bytes())
    row = data["results"][0]
    row["field_coverage"]["event:vpn/duser"]["checked"] = 3
    path.write_text(json.dumps(data))
    code, out = rerun(tmp_path, monkeypatch, suite, path)
    assert code == 1
    result = json.loads((out / "results.json").read_text())["results"][0]
    assert result["status"] == "fail" and result["verdict"] == "pass"
    assert result["events"] == row["events"] and result["plan_sha256"] == row["plan_sha256"]
    assert result["differences"] == ["baseline field event:vpn/duser checked 3 -> 2"]
    assert ET.parse(out / "junit.xml").findtext("testcase/failure") == result["differences"][0]


def test_case_selection_keeps_assertions_and_output_scope(tmp_path, monkeypatch, capsys):
    from tools.regression import _suite_digest

    definitions = [
        {**CASE, "id": "receipt", "tier": "ingest", "transport": "udp", "require_fields": ["src"]},
        {**CASE, "id": "skipped"},
        {**CASE, "id": "mismatch", "expected_events": 99},
    ]
    suite = Suite.model_validate(dict(version=1, cases=definitions))
    path = tmp_path / "checks.yaml"
    path.write_text(yaml.safe_dump(dict(version=1, cases=definitions)))
    out = tmp_path / "focused"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "regression",
            "--suite",
            str(path),
            "--case",
            "mismatch",
            "--out",
            str(out),
            "--case",
            "receipt",
        ],
    )
    assert main() == 1
    assert "2 of 3" in capsys.readouterr().err
    data = json.loads((out / "results.json").read_bytes())
    assert data["selection"] == {
        "source_suite_sha256": _suite_digest(suite),
        "total": 3,
        "selected": ["receipt", "mismatch"],
        "omitted": ["skipped"],
    }
    assert data["suite_sha256"] == _suite_digest(Suite(version=1, cases=suite.cases[::2]))
    assert data["suite_sha256"] != data["selection"]["source_suite_sha256"]
    receipt, mismatch = data["results"]
    assert receipt["case"]["transport"] == "udp" and receipt["status"] == "pass"
    assert receipt["field_coverage"]["src"]["checked"] == 98
    assert "99, observed 98" in mismatch["differences"][0]
    assert len(list((out / "evidence").glob("RUN-*/REPORT.md"))) == 2
    junit = ET.parse(out / "junit.xml").getroot()
    assert junit.get("name") == "replicant-offline-selection"
    assert junit.get("tests") == "2" and junit.get("failures") == "1"
    assert [node.get("name") for node in junit.findall("testcase")] == ["receipt", "mismatch"]


def test_case_selection_checks_entire_baseline_and_matches_by_id(tmp_path, baseline):
    suite, path = baseline
    ref = json.loads(path.read_bytes())
    assert "selection" not in ref
    out = tmp_path / "focused"
    assert run(suite, out, path, case_ids=["other"]) == 0
    assert len(suite.cases) == 2
    data = json.loads((out / "results.json").read_bytes())
    [row] = data["results"]
    assert row["baseline_run_id"] == ref["results"][1]["run_id"]
    assert data["selection"]["source_suite_sha256"] == ref["suite_sha256"]
    assert data["baseline_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    rejected = tmp_path / "invalid"
    with pytest.raises(ValueError, match="baseline suite differs"):
        run(suite, rejected, out / "results.json", case_ids=["other"])
    suite.cases[0].seed += 1
    with pytest.raises(ValueError, match="paired changed seed"):
        run(suite, rejected, path, case_ids=["other"])
    assert not rejected.exists()


@pytest.mark.parametrize("mode", ["--catalog", "--catalog-receipts"])
def test_case_selection_for_catalog(tmp_path, monkeypatch, mode):
    out = tmp_path / "focused"
    key = "REP-011-checkpoint"
    monkeypatch.setattr(sys, "argv", ["regression", mode, "--case", key, "--out", str(out)])
    assert main() == 0
    data = json.loads((out / "results.json").read_bytes())
    [row] = data["results"]
    assert row["case"]["id"] == key and row["case"]["seed"] == 1337
    assert row["case"]["transport"] == (None if mode == "--catalog" else "tcp")
    assert data["selection"]["total"] > 1


@pytest.mark.parametrize(
    "flags",
    [
        ["--case", "absent"],
        ["--case", ""],
        ["--case", "paired", "--case", "paired"],
        ["--case", "paired", "--case", "absent"],
        ["--out", "other"],
        ["--suite", "other"],
        ["--baseline", "first", "--baseline", "second"],
    ],
)
def test_case_selection_rejects_ambiguous_requests(tmp_path, monkeypatch, capsys, flags):
    path = tmp_path / "checks.yaml"
    path.write_text(yaml.safe_dump(dict(version=1, cases=[CASE])))
    out = tmp_path / "focused"
    monkeypatch.setattr("tools.regression._case", lambda *_: pytest.fail("should not run"))
    monkeypatch.setattr(
        sys, "argv", ["regression", *flags, "--suite", str(path), "--out", str(out)]
    )
    assert main() == 3
    expected = "--case" if "--case" in flags else "repeat"
    assert expected in capsys.readouterr().err.lower()
    assert not out.exists()
