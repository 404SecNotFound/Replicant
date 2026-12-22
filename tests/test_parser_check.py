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
"""Validate local CEF and synthetic offline parser exports against the plan."""

import hashlib
import json
import sys
from pathlib import Path

import pytest

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def plan(root, technique="REP-011", vendor="fortigate"):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, manifest_dir=str(root)))
    result = orch.validate(
        RunRequest(technique_id=technique, intensity="low", seed=1337, no_send=True)
    )
    return Path(result.evidence_path)


def run(pack, monkeypatch, capsys, export=None):
    from tools.parser_check import main

    options = ["--local"] if export is None else ["--export", str(export)]
    monkeypatch.setattr(sys, "argv", ["parser_check", str(pack), *options])
    capsys.readouterr()
    code = main()
    captured = capsys.readouterr()
    assert not captured.err
    assert "private-value" not in captured.out
    return code, json.loads(captured.out)


@pytest.mark.parametrize("vendor", VENDORS)
@pytest.mark.parametrize(
    ("technique", "count", "field"),
    [
        ("REP-001", 98, "out_bytes"),
        ("REP-011", 2, "tunnelip"),
        ("REP-016", 400, "rcode"),
        ("REP-020", 202, "qname"),
    ],
)
def test_rendered_fields_follow_the_plan(
    tmp_path, vendor, technique, count, field, monkeypatch, capsys
):
    pack = plan(tmp_path, technique, vendor)
    code, report = run(pack, monkeypatch, capsys)
    assert code == 0 and report["verdict"] == "pass", report
    assert report["source"] == "local" and report["detection"] == "not_run"
    assert report["vendor"] == vendor and report["technique"] == technique
    assert report["expected"] == report["observed"] == report["matched"] == count
    assert {"src", "eventtime", field} <= report["fields"].keys()
    assert all(r == {"missing": 0, "changed": 0} for r in report["fields"].values())


@pytest.fixture
def fixture(tmp_path):
    pack = plan(tmp_path)
    # Fixed parser output recorded from the two synthetic low-preset CEF lines.
    export = dict(
        parser="synthetic fixture",
        parser_revision="v1",
        telemetry_sha256=hashlib.sha256((pack / "telemetry.cef").read_bytes()).hexdigest(),
        complete=True,
        events=[
            dict(
                line=2,
                fields=dict(
                    eventtime=1752588600,
                    src="203.0.113.73",
                    duser="adoe",
                    reason="login-success",
                    tunnelip="10.20.30.223",
                    srccountry="Wadiya",
                ),
            ),
            dict(
                line=1,
                fields=dict(
                    eventtime=1752586800,
                    src="198.51.100.233",
                    duser="adoe",
                    reason="login-success",
                    tunnelip="10.20.30.100",
                    srccountry="Genovia",
                ),
            ),
        ],
    )
    return pack, export


def test_supplied_export_follows_source_lines_without_writing(fixture, monkeypatch, capsys):
    pack, data = fixture
    path = pack.parent / "parser.json"
    original = json.dumps(data).encode()
    path.write_bytes(original)
    code, report = run(pack, monkeypatch, capsys, path)
    assert code == 0 and report["matched"] == 2, report
    assert report["export_sha256"] == hashlib.sha256(original).hexdigest()
    assert report["telemetry_sha256"] == data["telemetry_sha256"]
    assert report["source"] == "export" and report["parser_revision"] == "v1"
    assert report["detection"] == "not_run"
    assert path.read_bytes() == original


@pytest.mark.parametrize("fault", ["empty", "type", "swap", "absent", "duplicate", "drop"])
def test_mapping_regressions_are_attributed_without_disclosing_rows(
    fixture, monkeypatch, capsys, fault
):
    pack, data = fixture
    second, first = data["events"]
    if fault == "empty":
        second["fields"]["src"] = ""
    if fault == "type":
        second["fields"]["eventtime"] = str(second["fields"]["eventtime"])
    if fault == "swap":
        first["fields"]["src"], second["fields"]["src"] = (
            second["fields"]["src"],
            first["fields"]["src"],
        )
    if fault == "absent":
        del second["fields"]["reason"]
    if fault == "duplicate":
        data["events"][0] = first
    if fault == "drop":
        data["events"].pop(0)
    path = pack.parent / "parser.json"
    path.write_text(json.dumps(data))
    code, report = run(pack, monkeypatch, capsys, path)
    assert code == 1 and report["verdict"] == "fail", report
    assert "adoe" not in json.dumps(report) and "198.51.100." not in json.dumps(report)
    if fault in ("drop", "duplicate"):
        assert report["missing_lines"] == [2]
        assert report["duplicate_lines"] == ([1] if fault == "duplicate" else [])
    else:
        key = {"type": "eventtime", "absent": "reason"}.get(fault, "src")
        item = report["fields"][key]
        assert item["first_line"] == (1 if fault == "swap" else 2)
        assert item["missing"] == int(fault in ("empty", "absent"))
        assert item["changed"] == {"swap": 2, "type": 1}.get(fault, 0)


@pytest.mark.parametrize(
    "fault",
    [
        "digest",
        "incomplete",
        "duplicate",
        "parser",
        "unknown_field",
        "bad_line",
        "broken",
        "stale",
        "legacy",
        "missing_file",
    ],
)
def test_untrusted_or_incomplete_inputs_never_receive_a_score(
    fixture, tmp_path, monkeypatch, capsys, fault
):
    pack, data = fixture
    if fault == "digest":
        data["telemetry_sha256"] = "0" * 64
    if fault == "incomplete":
        data["complete"] = False
    if fault == "parser":
        data["parser_revision"] = " "
    if fault == "unknown_field":
        data["events"][0]["fields"]["private-value"] = "private-value"
    if fault == "bad_line":
        data["events"][0]["line"] = 3
    if fault == "broken":
        (pack / "telemetry.cef").write_text("private-value")
    if fault in ("legacy", "stale"):
        path = pack / "replay.json"
        recipe = json.loads(path.read_text())
        if fault == "legacy":
            del recipe["artifact_sha256"], recipe["component_sha256"]
            recipe["schema_version"] = "1.0"
        else:
            recipe["component_sha256"]["renderer"] = "0" * 64
        path.write_text(json.dumps(recipe))
    raw = json.dumps(data)
    if fault == "duplicate":
        raw = '{"complete":false,' + raw[1:]
    export = tmp_path / "parser.json"
    if fault != "missing_file":
        export.write_text(raw)
    code, report = run(pack, monkeypatch, capsys, export)
    assert code == 2 and report["verdict"] == "inconclusive"
    assert report["reason"] and "matched" not in report


def test_unmapped_technique_stays_unmeasured(tmp_path, monkeypatch, capsys):
    code, report = run(plan(tmp_path, "REP-018"), monkeypatch, capsys)
    assert code == 2 and "unsupported" in report["reason"]


def test_bound_sample_is_inconclusive_even_when_hashes_verify(fixture, monkeypatch, capsys):
    pack, _ = fixture
    path = pack / "telemetry.json"
    sample = json.loads(path.read_bytes())
    sample.update(truncated=True, sample_count=1, events=sample["events"][:1])
    path.write_text(json.dumps(sample))
    recipe = json.loads((pack / "replay.json").read_bytes())
    recipe["artifact_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (pack / "replay.json").write_text(json.dumps(recipe))
    code, report = run(pack, monkeypatch, capsys)
    assert code == 2 and "complete" in report["reason"]


@pytest.mark.parametrize(
    ("vendor", "native"),
    [("fortigate", "FTNTFGTeventtime"), ("checkpoint", "rt"), ("paloalto", "proto")],
)
def test_local_check_uses_the_actual_parsed_value(tmp_path, monkeypatch, capsys, vendor, native):
    from tools import parser_check

    pack = plan(tmp_path, "REP-001", vendor)
    parse = parser_check.parse_cef_line

    def wrong_unit_or_protocol(line):
        record = parse(line)
        record[native] = "unknown" if native == "proto" else str(int(record[native]) * 1000)
        return record

    monkeypatch.setattr(parser_check, "parse_cef_line", wrong_unit_or_protocol)
    code, report = run(pack, monkeypatch, capsys)
    assert code == 1 and report["matched"] == 0
    key = "proto" if native == "proto" else "eventtime"
    assert report["fields"][key]["changed"] == 98


@pytest.mark.parametrize(
    "defect",
    [
        "seed",
        "plan",
        "links",
        "policy",
        "count",
        "check",
        "controls",
        "absent",
        "version",
        "ended",
        "intensity",
        "delivery",
        "types",
    ],
)
def test_inconsistent_plan_cannot_pass_with_refresh_of_file_digest(
    fixture, monkeypatch, capsys, defect
):
    pack, _ = fixture
    path = pack / "result.json"
    if defect in ("links", "policy", "count"):
        path = pack / "telemetry.json"
    if defect in ("version", "ended", "controls"):
        path = pack / "manifest.json"
    recipe = json.loads((pack / "replay.json").read_bytes())
    data = json.loads(path.read_text())
    if defect == "seed":
        data["seed"] += 1
    elif defect == "plan":
        data["dimensions"]["plan"] = "fail_contract"
    elif defect == "links":
        data["links"] = [{"match": "ambiguous"}] * 2
    elif defect == "count":
        data["sample_count"] = 2.0
    elif defect == "check":
        data["checks"][0]["status"] = "fail"
    elif defect == "controls":
        data["emitted_control_counts"]["positive"] -= 1
    elif defect == "absent":
        data["checks"].pop()
    elif defect == "version":
        recipe["replicant_version"] = data["replicant_version"] = "0.0.0"
    elif defect == "ended":
        data["ended_at"] = None
    elif defect == "intensity":
        data["intensity"] = "high"
    elif defect == "delivery":
        data["dimensions"]["delivery"] = "pass"
    elif defect == "types":
        data["seed"] = str(data["seed"])
    else:
        data["sample_strategy"] = "first-middle-last"
    path.write_text(json.dumps(data))
    recipe["artifact_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (pack / "replay.json").write_text(json.dumps(recipe))
    code, report = run(pack, monkeypatch, capsys)
    assert code == 2 and "matched" not in report


def test_documented_export_finds_a_dropped_row(fixture, monkeypatch, capsys):
    pack, _ = fixture
    guide = (Path(__file__).resolve().parents[1] / "tools/parser_check.md").read_text()
    path = pack.parent / "parser.json"
    path.write_text(guide.split("```json\n", 1)[1].split("```", 1)[0])
    code, report = run(pack, monkeypatch, capsys, path)
    assert code == 1 and report["matched"] == 1 and report["missing_lines"] == [2]


@pytest.mark.parametrize("key", ["rt", "cs4Label"])
def test_checkpoint_rejects_fractional_seconds_and_wrong_region_label(
    tmp_path, monkeypatch, capsys, key
):
    from tools import parser_check

    pack = plan(tmp_path, vendor="checkpoint")
    parse = parser_check.parse_cef_line

    def changed(line):
        record = parse(line)
        record[key] = str(int(record[key]) + 1) if key == "rt" else "Unrelated"
        return record

    monkeypatch.setattr(parser_check, "parse_cef_line", changed)
    code, report = run(pack, monkeypatch, capsys)
    assert code == 1 and report["matched"] == 0
    if key == "rt":
        assert report["fields"]["eventtime"]["changed"] == 2
    else:
        assert report["fields"]["srccountry"]["missing"] == 2


def compare_pair(pack, before, after, monkeypatch, capsys):
    from tools.parser_check import main

    args = ["parser_check", str(pack), "--compare"]
    for index, data in enumerate((before, after)):
        path = pack.parent / f"v{index}.json"
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        args.append(str(path))
    monkeypatch.setattr(sys, "argv", args)
    capsys.readouterr()
    code = main()
    output = capsys.readouterr()
    assert not output.err
    assert not any(s in output.out for s in ("private-value", "adoe", "198.51.100."))
    report = json.loads(output.out)
    assert report["detection"] == "not_run"
    return code, report


def test_equal_totals_can_mask_new_faults_on_the_same_field(fixture, monkeypatch, capsys):
    pack, old = fixture
    new = json.loads(json.dumps(old))
    new["parser_revision"] = "v2"
    new["events"].reverse()
    old["events"][1]["fields"]["src"] = "private-value"
    new["events"][1]["fields"]["src"] = " "
    old["events"][0]["fields"]["eventtime"] = None
    new["events"][1]["fields"]["eventtime"] = "1752588600"
    code, report = compare_pair(pack, old, new, monkeypatch, capsys)
    assert code == 1 and report["verdict"] == "fail" and report["regression"]
    assert report["baseline"]["fields"]["src"]["changed"] == 1
    assert report["candidate"]["fields"]["src"]["missing"] == 1
    assert report["baseline"]["parser_revision"] == "v1"
    assert report["candidate"]["parser_revision"] == "v2"
    assert report["baseline"]["export_sha256"] != report["candidate"]["export_sha256"]
    assert report["changes"] == {
        "newly_broken": [dict(line=2, field="src", before="pass", after="missing")],
        "recovered": [dict(line=1, field="src", before="changed", after="pass")],
        "persistent": [dict(line=2, field="eventtime", before="missing", after="changed")],
        "unassessed": [],
    }


@pytest.mark.parametrize("fault", ["missing", "duplicate"])
def test_lost_rows_never_imply_a_field_recovered(fixture, monkeypatch, capsys, fault):
    pack, old = fixture
    new = json.loads(json.dumps(old))
    new["parser_revision"] = "v2"
    del old["events"][0]["fields"]["reason"]
    if fault == "missing":
        new["events"].pop(0)
    else:
        new["events"].append(new["events"][0])
    code, report = compare_pair(pack, old, new, monkeypatch, capsys)
    changes = report["changes"]
    assert code == 1 and changes["recovered"] == []
    assert changes["newly_broken"] == [dict(line=2, field="row", before="pass", after=fault)]
    assert changes["unassessed"] == [
        dict(line=2, field="reason", before="missing", after="unassessed")
    ]
    code, reverse = compare_pair(pack, new, old, monkeypatch, capsys)
    assert code == 1 and not reverse["regression"]
    assert reverse["changes"]["recovered"][0]["field"] == "row"
    assert reverse["changes"]["unassessed"][0]["before"] == "unassessed"


@pytest.mark.parametrize("case", ["unchanged", "fixed", "persistent"])
def test_only_a_clean_candidate_passes(fixture, monkeypatch, capsys, case):
    pack, old = fixture
    new = json.loads(json.dumps(old))
    new["parser_revision"] = "v2"
    if case != "unchanged":
        old["events"].pop()
    if case == "persistent":
        new["events"].pop()
    code, report = compare_pair(pack, old, new, monkeypatch, capsys)
    assert not report["regression"]
    assert code == int(case == "persistent")
    assert len(report["changes"]["persistent"]) == int(case == "persistent")
    assert len(report["changes"]["recovered"]) == int(case == "fixed")
    assert report["verdict"] == report["candidate"]["verdict"]


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize("defect", ["parser", "revision", "digest", "line", "duplicate", "partial"])
def test_incompatible_parser_revisions_have_no_delta(fixture, monkeypatch, capsys, side, defect):
    pack, old = fixture
    pair = [old, json.loads(json.dumps(old))]
    pair[1]["parser_revision"] = "v2"
    bad = pair[side]
    if defect == "parser":
        bad["parser"] = "private-value"
    elif defect == "revision":
        bad["parser_revision"] = " " + pair[1 - side]["parser_revision"]
    elif defect == "digest":
        bad["telemetry_sha256"] = "0" * 64
    elif defect == "line":
        bad["events"][0]["line"] = 3
    elif defect == "duplicate":
        pair[side] = '{"complete": false,' + json.dumps(bad)[1:]
    else:
        bad["complete"] = False
    code, report = compare_pair(pack, *pair, monkeypatch, capsys)
    assert code == 2 and report["verdict"] == "inconclusive"
    assert "changes" not in report and "candidate" not in report
