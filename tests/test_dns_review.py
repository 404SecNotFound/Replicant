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
"""Check DNS reference conditions only on complete, exactly parsed plans."""

import hashlib
import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from tests.test_parser_check import plan
from tools import parser_check


def review(pack, monkeypatch, capsys, *options, code=0, export=None):
    source = ["--local"] if export is None else ["--export", str(export)]
    monkeypatch.setattr(sys, "argv", ["parser_check", str(pack), *source, "--dns-review", *options])
    capsys.readouterr()
    assert parser_check.main() == code
    output = capsys.readouterr()
    assert not output.err
    assert all(
        word not in output.out for word in ("private-value", "10.20.", ".invalid", "example.net")
    )
    data = json.loads(output.out)
    assert data["detection"] == "not_run"
    return data


@pytest.mark.parametrize("vendor", VENDORS)
def test_one_host_mixed_and_separate_windows(tmp_path, monkeypatch, capsys, vendor):
    pack = plan(tmp_path, "REP-016", vendor)
    data = review(pack, monkeypatch, capsys)
    assert data["parser_verdict"] == data["verdict"] == "pass"
    measured = data["dns_review"]["windows"]
    positive, benign, mixed = (measured[k] for k in ("positive", "benign", "mixed"))
    assert positive["distinct_failed_labels"] == 188
    assert positive["nx_ratio"] == 0.94 and positive["matched"]
    assert benign["distinct_failed_labels"] <= 5 and not benign["matched"]
    assert mixed["responses"] == 400 and 0.48 <= mixed["nx_ratio"] <= 0.54
    assert mixed["matched"] and mixed["mean_entropy"] >= 2.8
    for ratio, expected in [("0.9", ["mixed"]), ("0.95", ["positive", "mixed"])]:
        failed = review(pack, monkeypatch, capsys, "--min-nx-ratio", ratio, code=1)
        assert failed["dns_review"]["missed"] == expected
        assert failed["verdict"] == "fail" and failed["parser_verdict"] == "pass"
    review(pack, monkeypatch, capsys, "--min-nx-ratio", str(mixed["nx_ratio"]))


@pytest.mark.parametrize("vendor", VENDORS)
def test_short_history_misclassifies_known_name(tmp_path, monkeypatch, capsys, vendor):
    pack = plan(tmp_path, "REP-020", vendor)
    measure = review(pack, monkeypatch, capsys)["dns_review"]
    assert measure["history_names"] == measure["retained_names"] == 200
    assert measure["new_names"] == measure["known_queries"] == 1
    assert measure["false_contacts"] == measure["missed"] == 0
    truncated = review(pack, monkeypatch, capsys, "--history-seconds", "300", code=1)["dns_review"]
    assert truncated["false_contacts"] == 1 and truncated["retained_names"] == 0
    assert truncated["first_false_line"] in (201, 202)


@pytest.mark.parametrize("technique", ["REP-016", "REP-020"])
def test_reordered_export_and_faults(tmp_path, monkeypatch, capsys, technique):
    pack = plan(tmp_path, technique)
    sample = json.loads((pack / "telemetry.json").read_bytes())["events"]
    observed = [
        dict(
            line=i, fields={k: e.get(k, e["extra"].get(k)) for k in parser_check.FIELDS[technique]}
        )
        for i, e in enumerate(sample, 1)
    ]
    export = dict(
        complete=True,
        parser="fixture",
        parser_revision="rev-1",
        telemetry_sha256=hashlib.sha256((pack / "telemetry.cef").read_bytes()).hexdigest(),
        events=observed[::-1],
    )
    path = tmp_path / "observed.json"
    path.write_text(json.dumps(export))
    actual = review(pack, monkeypatch, capsys, export=path)
    assert actual["dns_review"] == review(pack, monkeypatch, capsys)["dns_review"]
    observed[-1]["fields"]["qname"] = "private-value"
    path.write_text(json.dumps(export))
    failed = review(pack, monkeypatch, capsys, export=path, code=1)
    assert failed["parser_verdict"] == "fail" and "dns_review" not in failed
    assert failed["fields"]["qname"]["first_line"] == len(observed)
    export["complete"] = False
    path.write_text(json.dumps(export))
    assert "dns_review" not in review(pack, monkeypatch, capsys, export=path, code=2)


@pytest.mark.parametrize(
    ("technique", "opts"),
    [
        ("REP-011", []),
        ("REP-016", ["--history-seconds", "50"]),
        ("REP-020", ["--min-nx-ratio", "0.5"]),
        ("REP-020", ["--history-seconds", "0"]),
        ("REP-016", ["--min-nx-ratio", "nan"]),
        ("REP-016", ["--min-nx-ratio", "1.1"]),
    ],
)
def test_reject_wrong_scope(tmp_path, monkeypatch, capsys, technique, opts):
    report = review(plan(tmp_path, technique), monkeypatch, capsys, *opts, code=2)
    assert report["verdict"] == "inconclusive" and "dns_review" not in report


def test_ci_uses_existing_parser_inputs():
    wf = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )
    steps = [
        s["run"] for s in wf["jobs"]["regression"]["steps"] if "--dns-review" in s.get("run", "")
    ]
    assert len(steps) == 2
    assert "REP-020" in steps[0] and "--full-cef" in steps[1]


def test_dns_lookback_includes_its_lower_boundary(tmp_path, monkeypatch, capsys):
    pack = plan(tmp_path, "REP-020")
    records = json.loads((pack / "telemetry.json").read_bytes())["events"]
    past = {r["extra"]["qname"]: r["eventtime"] for r in records[:200]}
    [repeated] = [r for r in records[200:] if r["extra"]["qname"] in past]
    age = repeated["eventtime"] - past[repeated["extra"]["qname"]]
    review(pack, monkeypatch, capsys, "--history-seconds", str(age))
    data = review(pack, monkeypatch, capsys, "--history-seconds", str(age - 1), code=1)
    assert data["dns_review"]["false_contacts"] == 1


def test_no_partial_comparison_or_implicit_review(tmp_path, monkeypatch, capsys):
    pack = plan(tmp_path, "REP-020")
    for flags in [["--local", "--history-seconds", "300"], ["--compare", "a", "b", "--dns-review"]]:
        monkeypatch.setattr(sys, "argv", ["parser_check", str(pack), *flags])
        capsys.readouterr()
        assert parser_check.main() == 2
        assert "dns_review" not in json.loads(capsys.readouterr().out)


def test_normalize_and_count_each_failed_label_once():
    from tools.dns_review import _window

    rows = [
        parser_check.Row(line=index, fields=dict(qname=name, rcode="NXDOMAIN"))
        for index, name in enumerate(["AAAA.invalid.", "aaaa.invalid", "abcd.invalid"], 1)
    ]
    result = _window(rows, 0.25)
    assert result["distinct_failed_labels"] == 2 and result["mean_entropy"] == 1
    assert result["nx_ratio"] == 1 and not result["matched"]
