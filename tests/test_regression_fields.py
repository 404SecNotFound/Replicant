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
"""Pin field coverage to the logical family of each observed payload."""

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from pydantic import ValidationError

from replicant.validation.receiver import LocalSyslogReceiver
from tools.regression import Case, Suite, run

TUNNEL = {
    "fortigate": "FTNTFGTtunnelip",
    "paloalto": "PanOSPrivateIPv4",
    "checkpoint": "office_mode_ip",
}


def mixed_case(vendor="fortigate", tier="plan", **updates):
    fields = ["src", f"event:vpn/{TUNNEL[vendor]}", "event:system/duser", "traffic:forward/dpt"]
    return Case.model_validate(
        dict(
            id="path",
            technique="REP-018",
            intensity="low",
            seed=1337,
            vendor=vendor,
            tier=tier,
            require_fields=fields,
        )
        | updates
    )


def run_case(case, out, expected):
    assert run(Suite(version=1, cases=[case]), out) == expected
    return json.loads((out / "results.json").read_bytes())["results"][0]


@pytest.mark.parametrize("vendor", TUNNEL)
@pytest.mark.parametrize("tier", ["plan", "ingest"])
def test_mixed_path_follows_observed_order(tmp_path, monkeypatch, vendor, tier):
    close = LocalSyslogReceiver.close

    def reverse(receiver):
        close(receiver)
        lines = receiver.path.read_text().splitlines()
        receiver.path.write_text("\n".join(reversed(lines)) + "\n")

    monkeypatch.setattr(LocalSyslogReceiver, "close", reverse)
    case = mixed_case(vendor, tier)
    row = run_case(case, tmp_path / "out", 0)
    assert {key: data["checked"] for key, data in row["field_coverage"].items()} == dict(
        zip(case.require_fields, (10, 2, 4, 4), strict=True)
    )
    assert all(data["missing"] == 0 for data in row["field_coverage"].values())
    pack = tmp_path / "out" / row["evidence"]
    assert " family=" not in (pack / "telemetry.cef").read_text()
    if tier == "ingest":
        links = json.loads((pack / "telemetry.json").read_bytes())["links"]
        assert links[0]["plan_index"] == 9
        assert links[-1]["family"] == "event:vpn"


def test_reports_wrong_family_and_unseen_family_in_json_and_junit(tmp_path):
    out = tmp_path / "out"
    case = mixed_case(require_fields=["event:vpn/dpt", "dns:dns-response/src"])
    row = run_case(case, out, 1)
    assert row["verdict"] == "pass"
    assert row["field_coverage"]["event:vpn/dpt"] == dict(
        checked=2, missing=2, first_missing_line=1
    )
    assert row["field_coverage"]["dns:dns-response/src"]["checked"] == 0
    failure = ET.parse(out / "junit.xml").findtext("testcase/failure")
    assert "line 1 missing event:vpn/dpt" in failure
    assert "dns:dns-response/src" in failure and "no rows" in failure


def test_missing_field_on_only_the_second_vpn_row(tmp_path, monkeypatch):
    from tools import regression

    parse = regression.parse_cef_line
    vpn_rows = 0

    def lost_field(line):
        nonlocal vpn_rows
        fields = parse(line)
        if "FTNTFGTtunnelip" in fields:
            vpn_rows += 1
            if vpn_rows == 2:
                fields["FTNTFGTtunnelip"] = " "
        return fields

    monkeypatch.setattr(regression, "parse_cef_line", lost_field)
    row = run_case(mixed_case(), tmp_path / "out", 1)
    coverage = row["field_coverage"]["event:vpn/FTNTFGTtunnelip"]
    assert coverage["checked"] == 2 and coverage["missing"] == 1
    assert coverage["first_missing_line"] > 1
    assert len(row["differences"]) == 1


@pytest.mark.parametrize(
    "defect",
    [
        "ambiguous",
        "unlinked",
        "misaligned",
        "repeated",
        "sample",
        "broken-link",
        "wrong-index-type",
    ],
)
def test_partial_or_ambiguous_evidence_cannot_earn_a_family_pass(tmp_path, monkeypatch, defect):
    from replicant.core.orchestrator import Orchestrator

    validate = Orchestrator.validate

    def damage(orch, *args, **kwargs):
        result = validate(orch, *args, **kwargs)
        path = Path(result.evidence_path) / "telemetry.json"
        data = json.loads(path.read_bytes())
        first, second = data["links"][:2]
        if defect == "sample":
            data["truncated"] = True
        elif defect == "broken-link":
            data["links"][0] = None
        elif defect == "wrong-index-type":
            first["observed_index"] = False
        elif defect == "ambiguous":
            first["match"] = "ambiguous"
        elif defect == "repeated":
            first["plan_index"] = second["plan_index"]
        elif defect == "misaligned":
            first["observed_index"] = 2
        else:
            first["plan_index"] = None
        path.write_text(json.dumps(data))
        return result

    monkeypatch.setattr(Orchestrator, "validate", damage)
    row = run_case(mixed_case(tier="ingest"), tmp_path / "out", 1)
    assert "requires" in row["differences"][0]
    assert not row["field_coverage"]


@pytest.mark.parametrize("key", ["event:vpn/", "/src", "vpn/duser", "event:vpn/x/y", " src", ""])
def test_invalid_field_selectors_fail_before_the_suite_runs(key):
    with pytest.raises(ValidationError):
        mixed_case(require_fields=[key])


def test_smoke_suite_includes_real_mixed_family_checks():
    import yaml

    suite = Suite.model_validate(yaml.safe_load(Path("tools/regression.yaml").read_bytes()))
    assert any(
        case.technique == "REP-018"
        and case.tier == "ingest"
        and "event:vpn/FTNTFGTtunnelip" in case.require_fields
        for case in suite.cases
    )
