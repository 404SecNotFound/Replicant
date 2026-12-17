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
"""The parsed scenario checks must preserve ordered links in all five catalog plans."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from tools import scenario_check as checker
from tools import scenario_compare


@pytest.mark.parametrize("vendor", VENDORS)
@pytest.mark.parametrize("scenario,expected", [("SCEN-001", 2626), ("SCEN-003", 2207)])
def test_actual_profiles(tmp_path, monkeypatch, capsys, scenario, expected, vendor):
    args = ["scenario_check", "--scenario", scenario, "--seed", "1337", "--vendor", vendor]
    monkeypatch.setattr(sys, "argv", [*args, "--prepare", str(tmp_path / "fixture")])
    assert checker.main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["matched"] == expected and report["checks"]["benign"]["checked"] > 0
    data = json.loads((tmp_path / "fixture/local.json").read_bytes())
    samples = data["events"]
    if scenario == "SCEN-003":
        assert samples[301]["fields"]["vpn_outcome"] == "failure"
        assert samples[2106]["fields"]["vpn_outcome"] == "success"
        samples[2106]["fields"]["vpn_outcome"] = "failure"
        field = "vpn_outcome"
        failed = {"spray_to_login", "assignment_to_callback"}
    else:
        samples[2048]["fields"]["dst"] = "private-address"
        field = "dst"
        failed = {"discovery_to_callback", "callback_to_egress"}
    samples.reverse()
    path = tmp_path / "parsed.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(sys, "argv", [*args, "--export", str(path)])
    assert checker.main() == 1
    out = capsys.readouterr().out
    assert "private" not in out
    result = json.loads(out)
    assert {k for k, v in result["checks"].items() if v["failed"]} == failed
    assert result["problems"][0]["fields"] == [field]


@pytest.mark.parametrize(
    "fault", ["source", "time", "peer", "credential", "assignment", "truncation", "control"]
)
def test_reference_must_form_the_join(monkeypatch, tmp_path, fault):
    original = checker.compose

    def broken(*args, **kwargs):
        plan = original(*args, **kwargs)
        if fault == "source":
            plan.events[0].src = "wrong"
        if fault == "peer":
            plan.events[2048].dst = "wrong"
        if fault == "time":
            plan.events[2048].eventtime = plan.events[0].eventtime
        if fault == "credential":
            for i in range(2106, 2109):
                plan.events[i].duser = "wrong"
        if fault == "assignment":
            plan.events[2106].extra["tunnelip"] = "wrong"
        if fault == "truncation":
            plan.stages[1].truncated = True
        if fault == "control":
            plan.events[9].control = "positive"
        return plan

    monkeypatch.setattr(checker, "compose", broken)
    scenario = "SCEN-003" if fault in ("credential", "assignment") else "SCEN-001"
    with pytest.raises(checker.Inconclusive):
        checker.check("fortigate", 1337, tmp_path / "new", None, scenario)
    assert not (tmp_path / "new").exists()


def test_dns_includes_last_control_and_rejects_a_broken_reference(tmp_path, monkeypatch):
    original = checker.compose
    plan = None

    def reuse(*args, **kwargs):
        nonlocal plan
        if plan is None:
            plan = original(*args, **kwargs)
        return plan

    monkeypatch.setattr(checker, "compose", reuse)
    root = tmp_path / "dns"
    result = checker.check("paloalto", 1337, root, None, "SCEN-002")
    assert result["matched"] == 194073
    assert result["checks"]["contact_to_dns"]["checked"] == 96003
    assert result["checks"]["benign"]["checked"] == 97000
    data = json.loads((root / "local.json").read_bytes())
    data["parser_revision"] = "lost-dns"
    assert data["events"][-1]["fields"].pop("qname")
    path = tmp_path / "private.json"
    path.write_text(json.dumps(data))
    del data
    result = checker.check("paloalto", 1337, None, path, "SCEN-002")
    assert result["problems"] == [{"line": 194073, "fields": ["qname"]}]
    assert result["checks"]["benign"]["failed"] == 1
    comparison = checker.check(
        "paloalto", 1337, None, path, "SCEN-002", baseline=root / "local.json"
    )
    [lost] = comparison["changes"]["newly_broken"]
    assert lost == dict(
        line=194073, field="qname", before="pass", after="missing", checks=["benign"]
    )
    plan.events[2070].dst = plan.events[2000].dst
    with pytest.raises(checker.Inconclusive):
        checker.check("paloalto", 1337, tmp_path / "wrong", None, "SCEN-002")


def test_cross_profile_repair_and_scopes(tmp_path, monkeypatch, capsys):
    args = ["scenario_compare", "--scenario", "SCEN-003"]
    for v in VENDORS:
        root = tmp_path / v
        checker.check(v, 1337, root, None, "SCEN-003")
        path = root / "local.json"
        data = json.loads(path.read_bytes())
        data["events"][301]["fields"].pop("vpn_outcome")
        path.write_text(json.dumps(data))
        args.extend(["--export", v, str(path)])
    monkeypatch.setattr(sys, "argv", args)
    assert scenario_compare.main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["findings"][0]["scope"] == "all_profiles"
    assert all("VPN" in r["action"] for r in result["remediation"])
    assert "DNS" in scenario_compare._action("fortigate", "qname", "changed")


def test_runs_in_ci_and_keeps_large_fixtures_outside_artifact():
    wf = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )
    [step] = [s for s in wf["jobs"]["regression"]["steps"] if "SCEN-002" in s.get("run", "")]
    assert "if" not in step and not step.get("continue-on-error")
    assert all(
        k in step["run"] for k in ("SCEN-001", "SCEN-003", "RUNNER_TEMP", "--prepare", *VENDORS)
    )
