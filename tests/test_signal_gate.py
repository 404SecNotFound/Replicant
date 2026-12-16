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
"""Check signal drift using real presets and controlled changes to local CEF."""

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.profiles.paloalto import PaloAltoProfile
from replicant.resources import TECHNIQUE_CATALOG
from tools.schema_drift import _kind

ROOT = Path(__file__).parents[1]
PORT = "traffic:forward/dpt"
SESSION = "traffic:forward/externalId"


@pytest.fixture
def subset(monkeypatch):
    from tools import signal_gate as gate

    def forbidden(*args, **kwargs):
        pytest.fail("the signal gate must never send")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    catalog = load_catalog(TECHNIQUE_CATALOG)
    policy = json.loads(gate.POLICY.read_bytes())
    signals = policy["signals"]
    assert {t for s in signals.values() for t in s["planned"]} == {t.id for t in catalog.techniques}
    chosen = ("REP-001", "REP-018")
    catalog.techniques = [catalog.by_id(t) for t in chosen]
    monkeypatch.setattr(gate, "load_catalog", lambda _: catalog)
    for field, signal in list(signals.items()):
        signal["planned"] = {k: v for k, v in signal["planned"].items() if k in chosen}
        if not signal["planned"]:
            del signals[field]
    return policy


def run(data, tmp_path, monkeypatch, capsys, code=0):
    from tools import signal_gate

    path = tmp_path / "review.json"
    raw = data if isinstance(data, str) else json.dumps(data)
    path.write_text(raw)
    monkeypatch.setattr(sys, "argv", ["signal_gate", "--policy", str(path)])
    assert signal_gate.main() == code
    out = capsys.readouterr()
    assert not out.err and not any(
        s in out.out for s in ("private-value", "10.20.", "CEF:", "8443")
    )
    report = json.loads(out.out)
    assert report["detection"] == report["delivery"] == "not_run"
    if code != 2:
        assert report["policy_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    return report


def test_committed_policy_on_mixed_and_single_family(subset, tmp_path, monkeypatch, capsys):
    data = run(subset, tmp_path, monkeypatch, capsys)
    assert data["verdict"] == "match" and data["differences"] == []
    assert data["events"] == 324 and data["matched_values"] == 98 * 23 + 10 * 9
    assert data["fields"] == dict(matched=50, unmapped=1, not_applicable=9, failed=0)


def test_numeric_substitution_on_final_line(subset, tmp_path, monkeypatch, capsys):
    render = Orchestrator.render_line
    n = 0

    def change(self, event):
        nonlocal n
        line = render(self, event)
        if self.profile.name == "fortigate":
            n += 1
            if n == 98:
                before = re.search(r" dpt=(\d+)", line)[1]
                assert before != "8443"
                assert _kind("dpt", before, {}, 0) == _kind("dpt", "8443", {}, 0) == "uint"
                return line.replace(f" dpt={before}", " dpt=8443")
        return line

    monkeypatch.setattr(Orchestrator, "render_line", change)
    data = run(subset, tmp_path, monkeypatch, capsys, code=1)
    assert data["verdict"] == "drift" and data["fields"]["failed"] == 1
    assert data["differences"] == [
        dict(
            technique="REP-001",
            profile="fortigate",
            field=PORT,
            kind="value",
            first_fault_line=98,
            faults={"changed": 1},
            planned=98,
            matched=97,
        )
    ]


def test_lost_mapping_does_not_hide_behind_known_gaps(subset, tmp_path, monkeypatch, capsys):
    original = PaloAltoProfile.detection_field_name

    def lose_session(self, field, **kwargs):
        return None if field == "externalId" else original(self, field, **kwargs)

    monkeypatch.setattr(PaloAltoProfile, "detection_field_name", lose_session)
    data = run(subset, tmp_path, monkeypatch, capsys, code=1)
    assert data["fields"]["unmapped"] == 2
    assert data["differences"] == [
        dict(
            technique="REP-001",
            profile="paloalto",
            field=SESSION,
            kind="mapping",
            before="cn1",
            after=None,
        )
    ]


def test_recovered_mapping_and_renamed_key_need_review(subset, tmp_path, monkeypatch, capsys):
    native = subset["signals"][SESSION]["native"]
    native.update(paloalto=None, fortigate="oldKey")
    data = run(subset, tmp_path, monkeypatch, capsys, code=1)
    assert {(d["kind"], d["before"], d["after"]) for d in data["differences"]} == {
        ("mapping", None, "cn1"),
        ("mapping", "oldKey", "externalId"),
    }


def test_equal_totals_do_not_hide_count_or_field_changes(subset, tmp_path, monkeypatch, capsys):
    signals = subset["signals"]
    signals["traffic:forward/src"]["planned"].update({"REP-001": 97, "REP-018": 5})
    signals["traffic:forward/old"] = signals.pop(PORT)
    data = run(subset, tmp_path, monkeypatch, capsys, code=1)
    for vendor in VENDORS:
        assert {
            (d["technique"], d["field"], d["kind"])
            for d in data["differences"]
            if d["profile"] == vendor
        } == {
            ("REP-001", PORT, "added"),
            ("REP-001", "traffic:forward/old", "removed"),
            ("REP-001", "traffic:forward/src", "planned"),
            ("REP-018", "traffic:forward/src", "planned"),
        }


@pytest.mark.parametrize("fault", ["bool", "negative", "vendor", "extra", "seed", "duplicate"])
def test_invalid_policy_is_inconclusive(subset, tmp_path, monkeypatch, capsys, fault):
    signal = subset["signals"][PORT]
    if fault in {"bool", "negative"}:
        signal["planned"]["REP-001"] = True if fault == "bool" else -1
    if fault == "vendor":
        del signal["native"]["fortigate"]
    if fault == "extra":
        signal["ignore"] = "private-value"
    if fault == "seed":
        subset["seed"] = 42
    if fault == "duplicate":
        subset = '{"seed":1337,' + json.dumps(subset)[1:]
    assert run(subset, tmp_path, monkeypatch, capsys, code=2)["verdict"] == "inconclusive"


def test_truncation_is_inconclusive(subset, tmp_path, monkeypatch, capsys):
    build = Orchestrator.build_plan

    def truncate(self, request):
        plan = build(self, request)
        plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", truncate)
    assert run(subset, tmp_path, monkeypatch, capsys, code=2)["verdict"] == "inconclusive"


def test_workflow_checks_values_on_pull_requests():
    workflow = yaml.safe_load((ROOT / ".github/workflows/offline-regression.yml").read_text())
    steps = workflow["jobs"]["regression"]["steps"]
    [step] = [s for s in steps if "python -m tools.signal_gate" in s.get("run", "")]
    assert "if" not in step and not step.get("continue-on-error")
    assert "set -o pipefail" in step["run"] and "| tee out/signal-gate.json" in step["run"]
