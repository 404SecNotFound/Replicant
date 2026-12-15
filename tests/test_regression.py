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

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
import yaml
from pydantic import ValidationError

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.regression import Case, Suite, catalog_suite, run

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
