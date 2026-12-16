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
"""Compare complete, line-bound synthetic parser observations, without majority voting."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from tools import scenario_check


@pytest.fixture(scope="module")
def local(tmp_path_factory):
    root = tmp_path_factory.mktemp("inputs")
    fixtures = {}
    for scenario in ["SCEN-004", "SCEN-005"]:
        fixtures[scenario] = {}
        for vendor in VENDORS:
            folder = root / scenario / vendor
            report = scenario_check.check(vendor, 1337, folder, None, scenario)
            assert report["verdict"] == "pass"
            fixtures[scenario][vendor] = (folder / "local.json").read_text()
    return fixtures


@pytest.fixture
def invoke(local, monkeypatch, capsys, tmp_path):
    def call(edit=None, scenario="SCEN-005", seed=1337, code=0):
        from tools import scenario_compare

        paths = {vendor: tmp_path / (vendor + ".json") for vendor in VENDORS}
        for vendor, path in paths.items():
            data = json.loads(local[scenario][vendor])
            data["events"].reverse()
            data.update(parser="private-name", parser_revision="private-build")
            path.write_text(json.dumps(data))
        if edit:
            edit(paths)
        args = ["scenario_compare", "--scenario", scenario, "--seed", str(seed)]
        for vendor, path in paths.items():
            args.extend(["--export", vendor, str(path)])
        monkeypatch.setattr(sys, "argv", args)
        assert scenario_compare.main() == code
        out = capsys.readouterr()
        assert not out.err and not any(
            x in out.out for x in ("private", "10.20.", "CEF:", str(tmp_path))
        )
        d = json.loads(out.out)
        assert d["detection"] == d["delivery"] == "not_run"
        assert d["verdict"] == {0: "pass", 1: "fail", 2: "inconclusive"}[code]
        if code == 2:
            assert "profiles" not in d and "findings" not in d
        return d

    return call


@pytest.mark.parametrize("scenario,expected", [("SCEN-004", 565), ("SCEN-005", 379)])
def test_reordered_exports_match_their_plan(invoke, scenario, expected):
    d = invoke(scenario=scenario)
    assert not d["findings"] and not d["remediation"]
    assert {s["matched"] for s in d["profiles"].values()} == {expected}
    assert len({s["telemetry_sha256"] for s in d["profiles"].values()}) == 3


def test_line_specific_scope_and_fault_types(invoke):
    def change(paths):
        for v, p in paths.items():
            d = json.loads(p.read_bytes())
            rows = {r["line"]: r["fields"] for r in d["events"]}
            rows[216].pop("tunnelip")
            if v != "fortigate":
                rows[234]["dpt"] = "445"
            if v == "checkpoint":
                rows[234]["eventtime"] *= 1000
            if v == "paloalto":
                rows[234]["duser"] = "private-user"
                rows[235]["src"] = "private-ip"
            p.write_text(json.dumps(d))

    d = invoke(change, code=1)
    rows = {(r["line"], r["field"]): r for r in d["findings"]}
    assert len(rows) == 5
    assert rows[216, "tunnelip"]["scope"] == "all_profiles"
    assert set(rows[216, "tunnelip"]["states"].values()) == {"missing"}
    assert rows[234, "dpt"]["scope"] == "some_profiles"
    assert rows[234, "dpt"]["states"] == dict(checkpoint="type", fortigate="pass", paloalto="type")
    assert rows[234, "duser"]["states"]["paloalto"] == "unexpected"
    assert rows[235, "src"]["states"]["paloalto"] == "changed"
    assert rows[234, "eventtime"]["scope"] == "single_profile"
    fixes = json.dumps(d["remediation"])
    for key in ("milliseconds", "FTNTFGTtunnelip", "PanOSPrivateIPv4", "office_mode_ip"):
        assert key in fixes
    assert d["profiles"]["paloalto"]["matched"] == 376


def test_unassessed_when_a_profile_has_no_unique_row(invoke):
    def change(paths):
        p = paths["fortigate"]
        d = json.loads(p.read_bytes())
        d["events"][-1] = d["events"][0]
        p.write_text(json.dumps(d))
        p = paths["checkpoint"]
        d = json.loads(p.read_bytes())
        d["events"][-1]["fields"]["src"] = "private-ip"
        d["events"][0]["fields"]["src"] = "private-ip"
        p.write_text(json.dumps(d))

    d = invoke(change, code=1)
    issues = d["findings"]
    assert [(r["line"], r["states"]["fortigate"]) for r in issues if r["field"] == "row"] == [
        (1, "missing"),
        (379, "duplicate"),
    ]
    assert [r["scope"] for r in issues if r["field"] == "src"] == ["unassessed"] * 2
    assert d["profiles"]["fortigate"]["matched"] == 377


def test_agreement_on_wrong_bytes_still_fails(invoke):
    def change(paths):
        for p in paths.values():
            d = json.loads(p.read_bytes())
            d["events"][0]["fields"]["out_bytes"] = 0
            p.write_text(json.dumps(d))

    d = invoke(change, scenario="SCEN-004", code=1)
    [issue] = d["findings"]
    assert (issue["line"], issue["field"], issue["scope"]) == (565, "out_bytes", "all_profiles")
    assert all("bytes" in r["action"] for r in d["remediation"])


@pytest.mark.parametrize(
    "bad",
    [
        "duplicate",
        "missing",
        "swap",
        "incomplete",
        "repeated_key",
        "foreign",
        "seed",
        "plan",
        "extra",
        "malformed",
    ],
)
def test_no_comparison_with_unusable_input(invoke, bad, monkeypatch, local):
    def change(paths):
        p = paths["paloalto"]
        d = json.loads(p.read_bytes())
        if bad == "duplicate":
            paths["fortigate"] = p
        if bad == "missing":
            del paths["checkpoint"]
        if bad == "swap":
            paths["fortigate"], paths["checkpoint"] = paths["checkpoint"], paths["fortigate"]
        if bad == "incomplete":
            d["complete"] = False
        if bad == "extra":
            d["events"][0]["fields"]["label"] = "private-value"
        raw = json.dumps(d)
        if bad == "repeated_key":
            raw = '{"parser":"private-value",' + raw[1:]
        if bad == "foreign":
            raw = local["SCEN-004"]["paloalto"]
        if bad == "malformed":
            raw = "private-value"
        p.write_text(raw)

    if bad == "plan":
        original = scenario_check.check

        def mismatch(vendor, *args, **kwargs):
            data = original(vendor, *args, **kwargs)
            if vendor == "paloalto":
                data["plan_sha256"] = "0" * 64
            return data

        monkeypatch.setattr(scenario_check, "check", mismatch)
    invoke(change, seed=7 if bad == "seed" else 1337, code=2)


def test_offline_ci_rechecks_both_sets():
    workflow = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )
    [step] = [
        s
        for s in workflow["jobs"]["regression"]["steps"]
        if "python -m tools.scenario_compare" in s.get("run", "")
    ]
    assert "if" not in step and not step.get("continue-on-error")
    for value in ("SCEN-004", "SCEN-005", "set -o pipefail", "local.json", "tee"):
        assert value in step["run"]


@pytest.mark.parametrize(
    "names", [(*VENDORS, "paloalto"), ("fortigate", "private-name", "checkpoint")]
)
def test_invalid_profile_list_never_starts_grading(names, monkeypatch, capsys):
    from tools import scenario_compare

    monkeypatch.setattr(scenario_check, "check", lambda *a, **kw: pytest.fail("wrong scope"))
    args = ["scenario_compare", "--scenario", "SCEN-004"]
    for v in names:
        args.extend(["--export", v, "private-file.json"])
    monkeypatch.setattr(sys, "argv", args)
    assert scenario_compare.main() == 2
    assert "private" not in capsys.readouterr().out


def test_a_failed_profile_cannot_pass_with_an_empty_fault_list(invoke, monkeypatch):
    original = scenario_check.check

    def lost_details(*args, **kwargs):
        result = original(*args, **kwargs)
        result["verdict"] = "fail"
        return result

    monkeypatch.setattr(scenario_check, "check", lost_details)
    invoke(code=2)
