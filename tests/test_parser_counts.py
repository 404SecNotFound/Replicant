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
"""Exercise rolling counts on complete CEF and normalized parser output."""

import argparse
import json
import sys
from pathlib import Path

import pytest

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from tools import count_windows, parser_check


def pack(root, technique="REP-003", vendor="fortigate", **options):
    orch = Orchestrator(
        load_catalog(TECHNIQUE_CATALOG), Settings(vendor=vendor, manifest_dir=str(root))
    )
    result = orch.validate(
        RunRequest(technique_id=technique, seed=1337, intensity="low", no_send=True, **options)
    )
    return Path(result.evidence_path)


@pytest.mark.parametrize("vendor", VENDORS)
@pytest.mark.parametrize("technique", ["REP-002", "REP-003", "REP-010"])
def test_same_counts_as_direct_cef_review(tmp_path, vendor, technique):
    source = pack(tmp_path, technique, vendor)
    direct = count_windows.review(
        argparse.Namespace(
            technique=technique,
            vendor=[vendor],
            seed=1337,
            intensity="low",
            threshold=None,
            window_seconds=60,
        )
    )
    report = parser_check.check(source, None, counts=count_windows.Options())
    assert report["verdict"] == report["parser_verdict"] == "pass"
    details = report["count_review"]
    assert details["threshold"] == direct["threshold"]
    assert details["windows"] == [dict(direct["profiles"][vendor], window_seconds=60)]
    assert report["plan_sha256"] == direct["plan_sha256"]


@pytest.fixture
def fixture(tmp_path):
    source = pack(tmp_path)
    path = source / "telemetry.cef"
    rows = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        row = parse_cef_line(line)
        fields = dict(
            src=row["src"],
            dst=row["dst"],
            dpt=int(row["dpt"]),
            proto=int(row["proto"]),
            eventtime=int(row["FTNTFGTeventtime"]),
            action=row["act"],
        )
        rows.append(dict(line=number, fields=fields))
    return source, dict(
        complete=True,
        parser="test",
        parser_revision="1",
        telemetry_sha256=file_digest(path),
        events=rows[::-1],
    )


def run(fixture, monkeypatch, capsys, *args, code=1):
    source, data = fixture
    path = source.parent / "export.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(sys, "argv", ["parser_check", str(source), "--export", str(path), *args])
    capsys.readouterr()
    assert parser_check.main() == code
    output = capsys.readouterr()
    assert not output.err
    assert all(s not in output.out for s in ("private-value", str(source), "CEF:", "10.20."))
    return json.loads(output.out)


def test_three_windows_keep_input_line_numbers_despite_reversed_export(
    fixture, monkeypatch, capsys
):
    data = run(
        fixture,
        monkeypatch,
        capsys,
        "--count-review",
        "--threshold",
        "11",
        "--window-seconds",
        "1",
        "--window-seconds",
        "60",
        "--window-seconds",
        "300",
    )
    assert data["parser_verdict"] == "pass" and data["verdict"] == "fail"
    assert data["delivery"] == data["detection"] == "not_run"
    short, minute, long = data["count_review"]["windows"]
    assert short["missed"] and short["threshold_range"] is None
    assert minute["verdict"] == "pass" and minute["threshold_range"] == dict(minimum=10, maximum=52)
    assert long["false_groups"] > 0
    local = parser_check.check(fixture[0], None, counts=count_windows.Options((1, 60, 300)))
    assert local["count_review"] == data["count_review"]


@pytest.mark.parametrize(
    "fault",
    [
        "src",
        "dst",
        "action",
        "proto",
        "eventtime",
        "dpt",
        "missing",
        "duplicate",
        "digest",
        "partial",
    ],
)
def test_no_threshold_for_damaged_input(fixture, monkeypatch, capsys, fault):
    data = fixture[1]
    rows = data["events"]
    if fault == "missing":
        rows.pop()
    elif fault == "duplicate":
        rows.append(rows[-1])
    elif fault == "digest":
        data["telemetry_sha256"] = "a" * 64
    elif fault == "partial":
        data["complete"] = False
    else:
        rows[-1]["fields"][fault] = "private-value"
    code = 2 if fault in {"digest", "partial"} else 1
    result = run(fixture, monkeypatch, capsys, "--count-review", code=code)
    assert "count_review" not in result
    if code == 1:
        assert result["parser_verdict"] == "fail"


def test_non_native_deny_is_not_silently_accepted(tmp_path, monkeypatch):
    source = pack(tmp_path, "REP-010", "checkpoint")
    monkeypatch.setattr(
        parser_check, "parse_cef_line", lambda line: dict(parse_cef_line(line), act="deny")
    )
    result = parser_check.check(source, None, counts=count_windows.Options())
    assert result["fields"]["action"]["changed"] == 100
    assert "count_review" not in result


def test_invalid_and_incompatible_options(fixture, tmp_path, monkeypatch, capsys):
    for flags in [
        ["--window-seconds", "5"],
        ["--threshold", "1"],
        ["--count-review", "--threshold", "1", "--threshold", "2"],
        ["--count-review", "--window-seconds", "60", "--window-seconds", "60"],
        ["--count-review", "--threshold", "0"],
        ["--count-review", "--window-seconds", "-1"],
        ["--count-review", "--session-review"],
        ["--count-review", "--dns-review"],
    ]:
        assert "count_review" not in run(fixture, monkeypatch, capsys, *flags, code=2)
    with pytest.raises(parser_check.Inconclusive):
        parser_check.check(fixture[0], None, counts=count_windows.Options(), baseline=tmp_path)
    for source in [
        pack(tmp_path, "REP-011"),
        pack(tmp_path, param_overrides={"unique_hosts": 256}),
    ]:
        with pytest.raises(parser_check.Inconclusive):
            parser_check.check(source, None, counts=count_windows.Options())
