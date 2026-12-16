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
"""Check per-group window boundaries on parsed fixture rows."""

import json
import sys
from argparse import Namespace
from pathlib import Path

import pytest
import yaml

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, technique, *args, code=0):
    from tools import count_windows

    monkeypatch.setattr(Orchestrator, "run", lambda *a, **kw: pytest.fail("unexpected delivery"))
    monkeypatch.setattr(
        sys, "argv", ["count_windows", technique, "--seed", "1337", "--intensity", "low", *args]
    )
    assert count_windows.main() == code
    result = capsys.readouterr()
    assert not result.err and not any(k in result.out for k in ("10.20.", "CEF:", "private-value"))
    report = json.loads(result.out)
    assert report["delivery"] == report["detection"] == "not_run"
    return report


@pytest.mark.parametrize(
    ("technique", "peak", "benign", "groups"),
    [("REP-002", 100, 9, 12), ("REP-003", 52, 9, 6), ("REP-010", 50, 4, 13)],
)
def test_peaks_and_inclusive_limits(monkeypatch, capsys, technique, peak, benign, groups):
    data = run(monkeypatch, capsys, technique)
    assert set(data["profiles"]) == {"fortigate", "paloalto", "checkpoint"}
    assert len(data["plan_sha256"]) == 64
    for row in data["profiles"].values():
        assert row["positive_peak"] == peak
        assert row["benign_peak"] == benign and row["benign_groups"] == groups
        assert row["threshold_range"] == {"minimum": benign + 1, "maximum": peak}
        assert row["first_match_line"] and not row["first_false_line"]
        assert not row["false_groups"] and not row["missed"]
    for threshold in [peak, benign + 1]:
        run(monkeypatch, capsys, technique, "--threshold", str(threshold))
    noisy = run(monkeypatch, capsys, technique, "--threshold", str(benign), code=1)
    missed = run(monkeypatch, capsys, technique, "--threshold", str(peak + 1), code=1)
    for vendor in data["profiles"]:
        assert noisy["profiles"][vendor]["first_false_line"]
        assert noisy["profiles"][vendor]["false_groups"] > 0
        assert missed["profiles"][vendor]["missed"]


def test_exact_window_repeats_and_ties():
    from tools.count_windows import measure

    # Same value at seconds 1 and 2. Expiry of the first must keep the second.
    rows = [(61, 4, 3), (1, 1, 1), (2, 2, 1), (60, 3, 2)]
    assert measure(rows, 60, 3) == (3, 4)
    assert measure([(1, 1, 1), (61, 2, 2)], 60, 2) == (1, None)
    assert measure([(1, 2, 2), (1, 1, 1), (1, 3, 1)], 1, 2) == (2, 2)


def test_no_threshold_can_separate_the_populations(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "REP-003", "--window-seconds", "1", "--threshold", "1", code=1)
    for row in data["profiles"].values():
        assert row["threshold_range"] is None and row["positive_peak"] == row["benign_peak"] == 1


@pytest.mark.parametrize("key", ["act", "rt", "src", "dpt"])
def test_invalid_native_row_withholds_range(monkeypatch, capsys, key):
    from tools import count_windows

    parse = count_windows.parse_cef_line

    def corrupt(line):
        fields = parse(line)
        if fields["device_vendor"] == "Check Point":
            fields[key] = "private-value"
        return fields

    monkeypatch.setattr(count_windows, "parse_cef_line", corrupt)
    data = run(monkeypatch, capsys, "REP-010", code=1)
    bad = data["profiles"]["checkpoint"]
    assert bad["first_fault_line"] == 1 and bad["field"] == key and "threshold_range" not in bad
    assert data["profiles"]["fortigate"]["verdict"] == "pass"


@pytest.mark.parametrize("flag", ["--window-seconds", "--threshold"])
def test_invalid_request(monkeypatch, capsys, flag):
    data = run(monkeypatch, capsys, "REP-002", flag, "0", code=2)
    assert data["verdict"] == "inconclusive" and "profiles" not in data


@pytest.mark.parametrize("fault", ["truncated", "control", "overlap"])
def test_incomplete_or_ambiguous_answer_key(monkeypatch, capsys, fault):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        if fault == "truncated":
            plan.truncated = True
        elif fault == "control":
            plan.events.pop()
        else:
            pos = next(e for e in plan.events if e.control == "positive")
            neg = next(e for e in plan.events if e.control == "negative")
            neg.src = pos.src
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    assert "profiles" not in run(monkeypatch, capsys, "REP-010", code=2)


def test_offline_workflow_requires_all_three_examples():
    path = Path(__file__).parents[1] / ".github" / "workflows" / "offline-regression.yml"
    steps = yaml.safe_load(path.read_text())["jobs"]["regression"]["steps"]
    [step] = [s for s in steps if "tools.count_windows" in s.get("run", "")]
    assert all(t in step["run"] for t in ("REP-002", "REP-003", "REP-010"))
    assert not step.get("continue-on-error") and "if" not in step


def test_changed_denial_control_cannot_justify_a_threshold(monkeypatch, capsys):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        next(e for e in plan.events if e.control == "negative").dpt = 1
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    assert "profiles" not in run(monkeypatch, capsys, "REP-010", code=2)


def test_compare_windows_once_per_profile(monkeypatch, capsys):
    from tools import count_windows

    parsed = 0
    parse = count_windows.parse_cef_line

    def observe(line):
        nonlocal parsed
        parsed += 1
        return parse(line)

    monkeypatch.setattr(count_windows, "parse_cef_line", observe)
    options = [
        "--seed",
        "42",
        "--intensity",
        "medium",
        "--window-seconds",
        "60",
        "--window-seconds",
        "300",
    ]
    data = run(monkeypatch, capsys, "REP-003", "--window-seconds", "1", *options, code=1)
    assert data["schema"] == "replicant-count-review-1"
    assert len({p["plan_sha256"] for p in data["plans"]}) == 4
    assert parsed == 3 * sum(p["events"] for p in data["plans"])
    short, minute, long = data["windows"]
    assert short["reason"] == "no_common_threshold" and short["threshold_range"] is None
    assert short["missed_samples"] == 12 and short["noisy_samples"] == 0
    assert minute["verdict"] == "pass"
    assert minute["threshold_range"] == {"minimum": 10, "maximum": 52}
    assert minute["upper_bound"] == dict(seed=1337, intensity="low", vendor="fortigate", maximum=52)
    assert long["threshold_range"] == {"minimum": 44, "maximum": 256}
    assert long["noisy_samples"] == 12 and long["missed_samples"] == 0
    assert long["reason"] == "threshold_outside_range"
    assert all(r["first_false_line"] for r in long["results"])
    for threshold in (44, 52):
        passed = run(
            monkeypatch,
            capsys,
            "REP-003",
            *options,
            "--threshold",
            str(threshold),
            "--vendor",
            "checkpoint",
        )
        assert all(len(w["results"]) == 4 for w in passed["windows"])


def test_incompatible_samples_without_individual_conflicts():
    from tools.count_windows import _window

    common = dict(intensity="low", vendor="fortigate")
    result = _window(
        60,
        [
            dict(common, seed=1, benign_peak=1, positive_peak=4, missed=True, false_groups=0),
            dict(common, seed=2, benign_peak=4, positive_peak=8, missed=False, false_groups=0),
        ],
    )
    assert result["reason"] == "no_common_threshold"
    assert result["lower_bound"]["seed"] == 2 and result["upper_bound"]["seed"] == 1
    assert result["threshold_range"] is None


def test_one_invalid_profile_prevents_common_range(monkeypatch, capsys):
    from tools import count_windows

    parse = count_windows.parse_cef_line

    def corrupt(line):
        fields = parse(line)
        if fields["device_vendor"] == "Check Point":
            fields.pop("src")
        return fields

    monkeypatch.setattr(count_windows, "parse_cef_line", corrupt)
    data = run(monkeypatch, capsys, "REP-010", "--seed", "0", code=1)
    [window] = data["windows"]
    assert window["reason"] == "field_blocker" and window["threshold_range"] is None
    assert "lower_bound" not in window and "missed_samples" not in window
    assert [r["vendor"] for r in window["results"] if "reason" in r] == ["checkpoint"] * 2


@pytest.mark.parametrize(
    "flags",
    [
        ("--seed", "1337"),
        ("--seed", "-1"),
        ("--intensity", "low"),
        ("--window-seconds", "60", "--window-seconds", "60"),
        ("--vendor", "fortigate", "--vendor", "fortigate"),
        ("--threshold", "11", "--threshold", "12"),
    ],
)
def test_no_silently_overwritten_values(monkeypatch, capsys, flags):
    assert run(monkeypatch, capsys, "REP-003", *flags, code=2)["verdict"] == "inconclusive"


def test_previous_replay_namespace_matches_cli(monkeypatch, capsys):
    from tools.count_windows import review

    args = Namespace(
        technique="REP-003",
        intensity="low",
        seed=1337,
        vendor=None,
        window_seconds=60,
        threshold=None,
    )
    expected = run(monkeypatch, capsys, "REP-003")
    assert dict(review(args), delivery="not_run", detection="not_run") == expected
    args.seed = 0
    args.threshold = 53
    result = review(args)
    assert result["seed"] == 0 and result["threshold"] == 53 and result["verdict"] == "blocked"
    args.threshold = 0
    with pytest.raises(ValueError):
        review(args)
