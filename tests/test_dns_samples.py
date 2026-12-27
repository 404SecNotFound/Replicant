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
"""Measure one DNS threshold across complete seed and preset combinations."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from tools import parser_check


def run(monkeypatch, capsys, technique, *options, code=0):
    from tools import dns_samples

    monkeypatch.setattr(sys, "argv", ["dns_samples", technique, *map(str, options)])
    capsys.readouterr()
    assert dns_samples.main() == code
    io = capsys.readouterr()
    assert not io.err
    assert all(token not in io.out for token in ("private-value", ".invalid", "10.20.", "CEF:"))
    report = json.loads(io.out)
    assert report["verdict"] == {0: "pass", 1: "fail", 2: "inconclusive"}[code]
    assert report["detection"] == report["delivery"] == "not_run"
    return report


@pytest.mark.parametrize("ratio,code", [(0.4825, 0), (0.5, 1)])
def test_mixed_responses_on_a_different_seed_set_the_limit(monkeypatch, capsys, ratio, code):
    data = run(
        monkeypatch,
        capsys,
        "REP-016",
        "--seed",
        1337,
        "--seed",
        42,
        "--min-nx-ratio",
        ratio,
        code=code,
    )
    assert len(data["samples"]) == 2
    first, second = data["samples"]
    assert first["plan_sha256"] != second["plan_sha256"]
    for sample in data["samples"]:
        assert set(sample["profiles"]) == set(VENDORS)
        assert all(row["matched"] == 400 for row in sample["profiles"].values())
    assert first["dns_review"]["verdict"] == "pass"
    assert second["dns_review"]["missed"] == (["mixed"] if code else [])
    assert data["common"] == dict(
        lower=0,
        lower_inclusive=True,
        upper=0.4825,
        upper_samples=[dict(seed=42, intensity="low", windows=["mixed"])],
        lower_samples=[],
    )


@pytest.mark.parametrize("seconds,code", [(3000, 0), (2999, 1)])
def test_longest_required_history_wins_over_all_seed_and_level_pairs(
    monkeypatch, capsys, seconds, code
):
    data = run(
        monkeypatch,
        capsys,
        "REP-020",
        "--seed",
        42,
        "--seed",
        1337,
        "--intensity",
        "medium",
        "--intensity",
        "low",
        "--history-seconds",
        seconds,
        code=code,
    )
    assert len(data["samples"]) == 4
    assert data["common"] == dict(
        minimum_history_seconds=3000,
        limiting_samples=[dict(seed=42, intensity="low", primer_line=21, evaluation_line=202)],
    )
    assert sum(s["dns_review"]["false_contacts"] for s in data["samples"]) == code


def test_high_preset_counts_rows_outside_archived_sample(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-016", "--intensity", "high", "--vendor", "paloalto")
    [sample] = data["samples"]
    assert sample["seed"] == 1337 and sample["events"] == 12800
    assert sample["profiles"]["paloalto"]["matched"] == 12800
    assert sample["dns_review"]["windows"]["mixed"]["responses"] == 12800


def test_single_renderer_fault_withholds_the_shared_threshold(monkeypatch, capsys):
    original = parser_check._local

    def changed(lines, profile, vendor, events, keys):
        rows = original(lines, profile, vendor, events, keys)
        if vendor == "checkpoint":
            rows[-1].fields["qname"] = "private-value"
        return rows

    monkeypatch.setattr(parser_check, "_local", changed)
    report = run(monkeypatch, capsys, "REP-020", code=1)
    assert report["common"] is None
    [sample] = report["samples"]
    assert "dns_review" not in sample
    assert sample["profiles"]["checkpoint"]["fields"]["qname"]["first_line"] == 202
    assert sample["profiles"]["fortigate"]["verdict"] == "pass"


def test_intersection_respects_open_lower_bound_and_all_ties():
    from tools.dns_samples import common_threshold

    def row(seed, lo, hi, inclusive):
        return dict(
            seed=seed,
            intensity="low",
            dns_review=dict(
                passing_nx_ratio=dict(
                    lower=lo, upper=hi, lower_inclusive=inclusive, limiting_windows=["mixed"]
                )
            ),
        )

    rows = [row(1, 0.2, 0.5, False), row(2, 0.2, 0.5, False)]
    result = common_threshold("REP-016", rows)
    assert result["lower"] == 0.2 and result["lower_inclusive"] is False
    assert [r["seed"] for r in result["upper_samples"]] == [1, 2]
    assert [r["seed"] for r in result["lower_samples"]] == [1, 2]
    assert common_threshold("REP-016", rows + [row(3, 0.0, 0.2, True)]) is None
    rows[0]["dns_review"]["passing_nx_ratio"] = None
    assert common_threshold("REP-016", rows) is None
    assert (
        common_threshold("REP-020", [dict(dns_review=dict(minimum_history_seconds=None))]) is None
    )


@pytest.mark.parametrize(
    "technique,options",
    [
        ("REP-016", ["--seed", 1, "--seed", 1]),
        ("REP-016", ["--seed", -1]),
        ("REP-016", ["--min-nx-ratio", "nan"]),
        ("REP-016", ["--min-nx-ratio", 0.5, "--min-nx-ratio", 0.4]),
        ("REP-016", ["--history-seconds", 100]),
        ("REP-020", ["--min-nx-ratio", 0.25]),
        ("REP-020", ["--history-seconds", 0]),
        ("REP-020", ["--intensity", "low", "--intensity", "low"]),
        ("REP-020", ["--vendor", "paloalto", "--vendor", "paloalto"]),
    ],
)
def test_bad_inputs_are_not_partial_results(monkeypatch, capsys, technique, options):
    report = run(monkeypatch, capsys, technique, *options, code=2)
    assert "common" not in report and "samples" not in report


def test_offline_workflow_exercises_both_multi_seed_conditions():
    path = Path(__file__).parents[1] / ".github/workflows/offline-regression.yml"
    steps = yaml.safe_load(path.read_text())["jobs"]["regression"]["steps"]
    [step] = [s for s in steps if "python -m tools.dns_samples" in s.get("run", "")]
    assert "if" not in step and not step.get("continue-on-error")
    for tech in ("REP-016", "REP-020"):
        assert f"python -m tools.dns_samples {tech} --seed 1337 --seed 42" in step["run"]
