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
"""The executive summary must keep lab, local and historical evidence separate."""

import json
import sys
import time
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tests.test_rep001_pilot import NOW, make_pair
from tools import specificity
from tools.coverage_snapshot import snapshot


def generate(root, ingest=False, drop=False):
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(manifest_dir=str(root / "logs")))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", seed=1337, no_send=True),
        tier="ingest" if ingest else "plan",
        ingest_transport="tcp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def run(root, out, monkeypatch, capsys, *opts, expected=0):
    from tools.validation_report import main

    monkeypatch.setattr(
        sys, "argv", ["validation_report", str(root), "--out", str(out), *map(str, opts)]
    )
    capsys.readouterr()
    code = main()
    io = capsys.readouterr()
    assert code == expected and "private-value" not in (io.err + io.out)
    if code == 2:
        return
    assert {p.name for p in out.iterdir()} == {"executive.html", "analyst.html"}
    pages = [(out / name).read_text() for name in ("executive.html", "analyst.html")]
    for page in pages:
        assert "<script" not in page and "private-value" not in page
        assert "default-src 'none'" in page and "@media print" in page
        assert not any(s in page for s in ("10.20.", "203.0.113.", "fixture rule", str(root)))
        assert "UTC" in page and "30 days" in page
    assert "RUN-" not in pages[0]
    return pages


def test_local_plan_cannot_imply_receipt_or_alerts(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    before = {f.name: f.read_bytes() for f in pack.iterdir()}
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys)
    for page in (brief, detail):
        assert "No current loopback measurements" in page
        assert "Lab rule outcome" in page and "Not measured" in page
    assert pack.name in detail and "parser-only" in detail and "REP-011" in detail
    assert before == {f.name: f.read_bytes() for f in pack.iterdir()}


def test_per_run_failure_survives_a_second_pass(tmp_path, monkeypatch, capsys):
    failed = generate(tmp_path, True, True)
    good = generate(tmp_path, True)
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys)
    assert brief.count("1 passed · 1 failed") == 2
    assert failed.name in detail and good.name in detail and "fail_no_events" in detail
    assert "Inspect failed runs" in detail


def test_stale_and_invalid_cannot_become_current(tmp_path, monkeypatch, capsys):
    old = generate(tmp_path)
    bad = generate(tmp_path)
    (bad / "result.json").write_text('{"private-value":1,"private-value":2}')
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now + 31 * 86400)
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys, expected=1)
    assert "No current local runs" in brief and "1 stale" in brief and "1 excluded" in brief
    assert old.name in detail and "Stale" in detail and "age" in detail and bad.name in detail


def test_missing_profile_and_existing_output(tmp_path, monkeypatch, capsys):
    generate(tmp_path)
    dest = tmp_path / "reports"
    brief, _ = run(tmp_path, dest, monkeypatch, capsys, "--vendor", "paloalto")
    assert "No current local runs" in brief and "paloalto" in brief
    before = (dest / "executive.html").read_bytes()
    run(tmp_path, dest, monkeypatch, capsys, expected=2)
    assert (dest / "executive.html").read_bytes() == before


@pytest.mark.parametrize("fault", ["pass", "stale", "partial", "scope"])
def test_private_pair_is_scoped_and_redacted(tmp_path, monkeypatch, capsys, fault):
    root = tmp_path / "packs"
    root.mkdir()
    pilot = tmp_path / "private-value"
    pilot.mkdir()
    make_pair(pilot)
    scope = pilot / "scope.json"
    data = json.loads(scope.read_bytes())
    data["owner"] = "<script>private-value</script>"
    scope.write_text(json.dumps(data))
    current = pilot / "current.json"
    current.write_bytes(scope.read_bytes())
    baseline = snapshot(root, "fortigate", NOW - 4100, 30)
    if fault == "stale":
        baseline["as_of"] = NOW
    if fault == "partial":
        (pilot / "negative.json").write_text("{}")
    if fault == "scope":
        current.write_text(json.dumps(dict(data, owner="different")))
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    monkeypatch.setattr(time, "time", lambda: NOW)
    brief, detail = run(
        root,
        tmp_path / "reports",
        monkeypatch,
        capsys,
        "--pilot",
        pilot,
        "--current-scope",
        current,
    )
    label = {"pass": "Passed", "stale": "Stale", "scope": "Stale", "partial": "Inconclusive"}[fault]
    for page in (brief, detail):
        assert f"Lab rule outcome</dt><dd>{label}</dd>" in page
        assert "RUN-20250616" not in page


@pytest.fixture(scope="module")
def examples(tmp_path_factory):
    root = tmp_path_factory.mktemp("examples")
    data, truth, events = specificity._fixture(1337)
    (root / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(root, data, truth, events)
    return root


@pytest.mark.parametrize(
    ("case", "age", "label"),
    [
        ("unchanged", 0, "0 of 12"),
        ("noisy", 0, "12 false alerts"),
        ("missed", 0, "6 of 12"),
        ("incomplete", 0, "Inconclusive"),
        ("unchanged", 31, "Stale"),
        ("unchanged", -1, "Inconclusive"),
    ],
)
def test_numeric_fixture_never_promotes_lab_status(
    tmp_path, examples, monkeypatch, capsys, case, age, label
):
    observed = int(time.time()) - age * 86400
    pages = run(
        tmp_path,
        tmp_path / "reports",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / (case + ".json"),
        "--observed-at",
        observed,
    )
    for page in pages:
        assert label in page and "Lab rule outcome</dt><dd>Not measured</dd>" in page
        if age or case == "incomplete":
            assert "of 12" not in page
    if case == "missed":
        assert all("6 newly missed cases" in page for page in pages)
    if case == "noisy":
        assert all("6 benign entities with increased alerts" in page for page in pages)
        assert "scheduled_service" in pages[1] and "scheduled_service" not in pages[0]


def test_unpaired_inputs_do_not_write_a_partial_report(tmp_path, monkeypatch, capsys):
    out = tmp_path / "reports"
    run(tmp_path, out, monkeypatch, capsys, "--pilot", tmp_path / "private-value", expected=2)
    assert not out.exists()
