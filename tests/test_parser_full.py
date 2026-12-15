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
"""Complete parser input for a bounded plan archive."""

import json
import shutil
import sys
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest, sample_indices
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from tools import parser_check

# The first row outside the retained first/middle/last windows, one-based.
OMITTED = 3334


@pytest.fixture(scope="module")
def large_plan(tmp_path_factory):
    root = tmp_path_factory.mktemp("full")
    orch = Orchestrator(
        load_catalog(TECHNIQUE_CATALOG), Settings(vendor="fortigate", manifest_dir=str(root))
    )
    request = RunRequest(
        technique_id="REP-016", intensity="high", seed=1337, no_send=True, controls="both"
    )
    pack = Path(orch.validate(request).evidence_path)
    full = root / "full.cef"
    orch.run(request.model_copy(update={"to_file": str(full)}))
    assert len(full.read_bytes().splitlines()) == 12800
    assert len((pack / "telemetry.cef").read_bytes().splitlines()) == 10000
    assert OMITTED - 1 not in sample_indices(12800)
    return pack, full


def run(monkeypatch, capsys, pack, full=None, export=None):
    args = ["parser_check", str(pack)]
    if full is not None:
        args.extend(["--full-cef", str(full)])
    args.extend(["--export", str(export)] if export else ["--local"])
    monkeypatch.setattr(sys, "argv", args)
    capsys.readouterr()
    code = parser_check.main()
    captured = capsys.readouterr()
    assert not captured.err
    assert "private-value" not in captured.out and ".invalid" not in captured.out
    report = json.loads(captured.out)
    assert report["detection"] == "not_run"
    if code == 2:
        assert report["verdict"] == "inconclusive" and "matched" not in report
    return code, report


def test_full_local_input_is_separate_from_the_archive(large_plan, monkeypatch, capsys):
    pack, full = large_plan
    before = {p.name: file_digest(p) for p in pack.iterdir()}
    digest = file_digest(full)
    code, report = run(monkeypatch, capsys, pack, full)
    assert code == 0 and report["source"] == "local", report
    assert report["input"] == "full_render" and report["sample_count"] == 10000
    assert report["sample_sha256"] == before["telemetry.cef"]
    assert report["telemetry_sha256"] == digest != report["sample_sha256"]
    assert report["expected"] == report["matched"] == report["observed"] == 12800
    assert {p.name: file_digest(p) for p in pack.iterdir()} == before
    assert file_digest(full) == digest


def test_sample_alone_cannot_yield_a_parser_verdict(large_plan, monkeypatch, capsys):
    pack, _ = large_plan
    code, report = run(monkeypatch, capsys, pack)
    assert code == 2 and "--full-cef" in report["reason"]


@pytest.mark.parametrize("defect", ["outside", "short", "extra", "sample", "newline"])
def test_verify_every_byte_before_scoring(large_plan, tmp_path, monkeypatch, capsys, defect):
    pack, full = large_plan
    lines = full.read_bytes().splitlines(keepends=True)
    if defect == "outside":
        # Leave all pivots and every retained line intact.
        lines[OMITTED - 1] = lines[OMITTED - 1].replace(b"Fortinet", b"Modified")
    elif defect == "short":
        del lines[OMITTED - 1]
    elif defect == "extra":
        lines.append(b"private-value")
    elif defect == "newline":
        lines[-1] = lines[-1].rstrip(b"\n")
    else:
        lines = [(pack / "telemetry.cef").read_bytes()]
    changed = tmp_path / "private-value.cef"
    changed.write_bytes(b"".join(lines))
    assert run(monkeypatch, capsys, pack, changed)[0] == 2


@pytest.mark.parametrize("defect", ["truncated", "strategy", "count", "original", "events", "cef"])
def test_rehashed_sample_must_still_match_the_plan(
    large_plan, tmp_path, monkeypatch, capsys, defect
):
    original, full = large_plan
    pack = shutil.copytree(original, tmp_path / "pack")
    if defect == "cef":
        path = pack / "telemetry.cef"
        path.write_bytes(path.read_bytes().replace(b"Fortinet", b"Modified", 1))
    else:
        path = pack / "telemetry.json"
        data = json.loads(path.read_bytes())
        if defect == "events":
            data["events"][3333] = data["events"][3332]
        elif defect == "strategy":
            data["sample_strategy"] = "all"
        elif defect == "truncated":
            data["truncated"] = False
        elif defect == "original":
            data["original_count"] -= 1
        else:
            data["sample_count"] -= 1
        path.write_text(json.dumps(data))
    recipe = json.loads((pack / "replay.json").read_bytes())
    recipe["artifact_sha256"][path.name] = file_digest(path)
    (pack / "replay.json").write_text(json.dumps(recipe))
    assert run(monkeypatch, capsys, pack, full)[0] == 2


@pytest.fixture(scope="module")
def normalized(large_plan):
    _, full = large_plan
    rows = []
    for i, line in enumerate(full.read_text().splitlines(), 1):
        parsed = parse_cef_line(line)
        fields = dict(
            src=parsed["src"],
            dst=parsed["dst"],
            dpt=int(parsed["dpt"]),
            proto=int(parsed["proto"]),
            eventtime=int(parsed["FTNTFGTeventtime"]),
            qname=parsed["FTNTFGTqname"],
            rcode=parsed["FTNTFGTrcode"],
        )
        rows.append(dict(line=i, fields=fields))
    return json.dumps(
        dict(
            parser="fixture",
            parser_revision="v1",
            complete=True,
            telemetry_sha256=file_digest(full),
            events=rows,
        )
    )


@pytest.mark.parametrize("case", ["pass", "missing", "changed", "sample_digest"])
def test_export_uses_full_source_line_numbers(
    large_plan, normalized, tmp_path, monkeypatch, capsys, case
):
    pack, full = large_plan
    data = json.loads(normalized)
    if case == "missing":
        del data["events"][OMITTED - 1]
    elif case == "changed":
        data["events"][OMITTED - 1]["fields"]["qname"] = "private-value"
    elif case == "sample_digest":
        data["telemetry_sha256"] = file_digest(pack / "telemetry.cef")
    path = tmp_path / "parser.json"
    path.write_text(json.dumps(data))
    code, report = run(monkeypatch, capsys, pack, full, path)
    if case == "sample_digest":
        assert code == 2
        return
    assert report["source"] == "export" and report["input"] == "full_render"
    assert report["telemetry_sha256"] == file_digest(full)
    if case == "pass":
        assert code == 0 and report["matched"] == 12800
    else:
        assert code == 1 and report["matched"] == 12799
        if case == "missing":
            assert report["missing_lines"] == [OMITTED]
        else:
            assert report["fields"]["qname"] == {"missing": 0, "changed": 1, "first_line": OMITTED}


def test_local_parser_can_fail_outside_the_sample(large_plan, monkeypatch, capsys):
    pack, full = large_plan
    number = 0

    def omit_field(line):
        nonlocal number
        number += 1
        parsed = parse_cef_line(line)
        if number == OMITTED:
            del parsed["FTNTFGTrcode"]
        return parsed

    monkeypatch.setattr(parser_check, "parse_cef_line", omit_field)
    code, report = run(monkeypatch, capsys, pack, full)
    assert code == 1 and report["matched"] == 12799
    assert report["fields"]["rcode"] == {"missing": 1, "changed": 0, "first_line": OMITTED}


def test_export_digest_cannot_authorize_a_different_render(
    large_plan, normalized, tmp_path, monkeypatch, capsys
):
    pack, full = large_plan
    lines = full.read_bytes().splitlines(keepends=True)
    lines[OMITTED - 1] = lines[OMITTED - 1].replace(b"Fortinet", b"Modified")
    changed = tmp_path / "other.cef"
    changed.write_bytes(b"".join(lines))
    data = json.loads(normalized)
    data["telemetry_sha256"] = file_digest(changed)
    path = tmp_path / "parser.json"
    path.write_text(json.dumps(data))
    assert run(monkeypatch, capsys, pack, changed, path)[0] == 2


def test_revision_comparison_outside_the_archive(large_plan, normalized, tmp_path):
    pack, full = large_plan
    baseline = tmp_path / "baseline.json"
    baseline.write_text(normalized)
    candidate = tmp_path / "candidate.json"
    data = json.loads(normalized)
    data["parser_revision"] = "v2"
    del data["events"][OMITTED - 1]["fields"]["rcode"]
    candidate.write_text(json.dumps(data))
    report = parser_check.check(pack, candidate, full, baseline=baseline)
    assert report["input"] == "full_render"
    assert report["candidate"]["matched"] == 12799
    assert report["changes"]["newly_broken"] == [
        dict(line=OMITTED, field="rcode", before="pass", after="missing")
    ]
    with pytest.raises(parser_check.Inconclusive, match="sampled"):
        parser_check.check(pack, candidate, baseline=baseline)
