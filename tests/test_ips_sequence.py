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
"""Distinguish an ordered sample from its reversed twin and unrelated records."""

import json
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, *args, code=0):
    from tools.ips_sequence import main

    def forbidden(*args, **kwargs):
        pytest.fail("sequence measurement must stay offline")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    monkeypatch.setattr(sys, "argv", ["ips_sequence", "--seed", "1337", *args])
    assert main() == code
    out = capsys.readouterr()
    assert not out.err
    assert not any(s in out.out for s in ("CEF:", "private-value", "203.0.113.", "10.20."))
    data = json.loads(out.out)
    assert data["delivery"] == data["detection"] == "not_run"
    return data


@pytest.mark.parametrize("level,stages,n", [("low", 3, 38), ("medium", 4, 180), ("high", 5, 664)])
def test_real_presets_and_reversed_control(monkeypatch, capsys, level, stages, n):
    build = Orchestrator.build_plan

    def without_stage(self, request):
        plan = build(self, request)
        for event in plan.events:
            event.extra.pop("stage", None)
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", without_stage)
    data = run(monkeypatch, capsys, "--intensity", level)
    assert data["stages"] == stages and data["events"] == n
    assert data["verdict"] == "pass" and len(data["plan_sha256"]) == 64
    assert set(data["profiles"]) == {"fortigate", "paloalto", "checkpoint"}
    durations = set()
    for profile in data["profiles"].values():
        assert profile["ordered_pairs"] == 1
        assert profile["other_ordered_pairs"] == 0
        assert profile["all_stages_pairs"] == 2
        assert profile["reverse_pairs"] == 1
        assert profile["outgoing_rows"] > 0 if level == "high" else profile["outgoing_rows"] == 0
        durations.add(profile["minimum_seconds"])
    assert len(durations) == 1


def test_shortest_inclusive_window_and_one_second_miss(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--intensity", "low", "--window-seconds", "1061")
    for vendor in data["profiles"].values():
        assert vendor["minimum_seconds"] == 1061 and vendor["ordered_pairs"] == 1
    short = run(monkeypatch, capsys, "--window-seconds", "1060", "--vendor", "checkpoint", code=1)
    assert short["verdict"] == "blocked" and list(short["profiles"]) == ["checkpoint"]
    row = short["profiles"]["checkpoint"]
    assert row["minimum_seconds"] == 1061 and row["ordered_pairs"] == 0
    assert row["reason"] == "window_too_short"
    assert short["plan_sha256"] == data["plan_sha256"]


def test_equal_seconds_or_wrong_order_cannot_advance_a_chain():
    from tools.ips_sequence import shortest_span

    assert shortest_span([(4, 1), (4, 0), (6, 2)], 3) is None
    assert shortest_span([(1, 2), (3, 1), (4, 0)], 3) is None
    assert shortest_span([(18, 2), (10, 0), (8, 1), (1, 0), (6, 0), (12, 1), (14, 2)], 3) == 4
    assert shortest_span([(0, 0), (1, 1), (2, 2), (3, 0), (10, 1), (11, 2)], 3) == 2


@pytest.mark.parametrize(
    "vendor,old,new",
    [
        ("paloalto", "cn2Label=Direction", "cn2Label=private-value"),
        ("paloalto", " cn2=1 ", " cn2=0 "),
        ("checkpoint", " deviceDirection=1 ", " deviceDirection=0 "),
        ("checkpoint", "cs2Label=Protection ID", "cs2Label=private-value"),
        ("fortigate", " FTNTFGTdirection=outgoing ", " FTNTFGTdirection=incoming "),
        ("fortigate", " FTNTFGTattackid=", " removed="),
        ("checkpoint", " rt=", " removed="),
        ("paloalto", " src=", " omitted="),
        ("paloalto", " cs2=critical ", " cs2=low "),
    ],
)
def test_one_bad_outbound_row_blocks_only_its_profile(monkeypatch, capsys, vendor, old, new):
    render = Orchestrator.render_line
    changed = False

    def corrupt(self, event):
        nonlocal changed
        line = render(self, event)
        if (
            self.profile.name == vendor
            and not changed
            and event.control == "negative"
            and event.extra["direction"] == "outgoing"
        ):
            assert old in line
            changed = True
            return line.replace(old, new)
        return line

    monkeypatch.setattr(Orchestrator, "render_line", corrupt)
    data = run(monkeypatch, capsys, "--intensity", "high", code=1)
    row = data["profiles"][vendor]
    assert row["first_fault_line"] > 0 and row["faults"]
    assert "minimum_seconds" not in row
    assert {v for v, r in data["profiles"].items() if r["verdict"] == "blocked"} == {vendor}


@pytest.mark.parametrize("fault", ["truncated", "no_negative", "duplicate", "zero_window"])
def test_incomplete_inputs_withhold_decision(monkeypatch, capsys, fault):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        if fault == "truncated":
            plan.truncated = True
        if fault == "no_negative":
            plan.events = [e for e in plan.events if e.control == "positive"]
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    render = Orchestrator.render_line
    if fault == "duplicate":
        monkeypatch.setattr(
            Orchestrator, "render_line", lambda self, e: render(self, e) + " src=private-value"
        )
    args = ("--window-seconds", "0") if fault == "zero_window" else ()
    data = run(monkeypatch, capsys, *args, code=2)
    assert data["verdict"] == "inconclusive" and "profiles" not in data


def test_ci_checks_the_reversed_endpoint_and_retains_the_report():
    from pathlib import Path

    import yaml

    path = Path(__file__).parents[1] / ".github/workflows/offline-regression.yml"
    workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    steps = workflow["jobs"]["regression"]["steps"]
    step = next(s for s in steps if "tools.ips_sequence" in s.get("run", ""))
    assert "if" not in step and "continue-on-error" not in step
    assert "set -o pipefail" in step["run"]
    assert "--intensity high --seed 1337" in step["run"]
    assert "tee out/ips-sequence.json" in step["run"]


def test_repeated_selections_measure_each_plan_and_profile_once(monkeypatch, capsys):
    from replicant.scenario.engine import _IPS_STAGES

    build, render = Orchestrator.build_plan, Orchestrator.render_line
    plans = {}
    rendered = 0

    def record(self, request):
        key = request.seed, request.intensity
        assert key not in plans
        plans[key] = build(self, request)
        return plans[key]

    def count(self, event):
        nonlocal rendered
        rendered += 1
        return render(self, event)

    monkeypatch.setattr(Orchestrator, "build_plan", record)
    monkeypatch.setattr(Orchestrator, "render_line", count)
    data = run(
        monkeypatch,
        capsys,
        "--seed",
        "42",
        "--intensity",
        "low",
        "--intensity",
        "medium",
        "--intensity",
        "high",
        "--window-seconds",
        "1061",
        "--window-seconds",
        "1523",
        "--window-seconds",
        "1524",
        code=1,
    )
    assert data["schema"] == "replicant-ips-windows-1"
    assert len(plans) == len(data["plans"]) == 6
    assert data["samples"] == 18
    assert rendered == 3 * sum(len(p.events) for p in plans.values())
    assert data["minimum_seconds"] == 1524
    assert [w["matched_samples"] for w in data["windows"]] == [15, 15, 18]
    assert [w["verdict"] for w in data["windows"]] == ["blocked", "blocked", "pass"]
    expected = [
        dict(intensity="low", seed=42, vendor=v, minimum_seconds=1524)
        for v in ["fortigate", "paloalto", "checkpoint"]
    ]
    assert data["limiting_samples"] == data["windows"][1]["missed_samples"] == expected
    for sample in data["plans"]:
        original = plans[sample["seed"], sample["intensity"]]
        for profile in sample["profiles"].values():
            assert profile["reverse_pairs"] == 1 and profile["other_ordered_pairs"] == 0
            chain = [original.events[line - 1] for line in profile["stage_lines"]]
            assert [e.extra["stage"] for e in chain] == [
                stage[0] for stage in _IPS_STAGES[: sample["stages"]]
            ]
            assert all(e.control == "positive" for e in chain)
            assert chain[-1].eventtime - chain[0].eventtime == profile["minimum_seconds"]


def test_repeated_windows_and_scalar_compatibility(monkeypatch, capsys):
    from argparse import Namespace

    from tools.ips_sequence import review

    args = Namespace(seed=1337, intensity="low", vendor=["checkpoint"], window_seconds=1061)
    single = run(monkeypatch, capsys, "--window-seconds", "1061", "--vendor", "checkpoint")
    assert single["schema"] == "replicant-ips-sequence-1"
    assert dict(review(args), detection="not_run", delivery="not_run") == single
    assert "stage_lines" not in single["profiles"]["checkpoint"]
    multi = run(
        monkeypatch,
        capsys,
        "--window-seconds",
        "1061",
        "--window-seconds",
        "1062",
        "--vendor",
        "checkpoint",
    )
    assert multi["samples"] == 1 and multi["minimum_seconds"] == 1061
    assert multi["plans"][0]["plan_sha256"] == single["plan_sha256"]
    unlimited = run(monkeypatch, capsys, "--seed", "0", "--vendor", "paloalto")
    assert unlimited["windows"] == [] and unlimited["samples"] == 2
    assert unlimited["minimum_seconds"] == 1166


def test_one_invalid_profile_withholds_common_minimum(monkeypatch, capsys):
    render = Orchestrator.render_line

    def corrupt(self, event):
        line = render(self, event)
        if self.profile.name == "paloalto" and event.extra["direction"] == "outgoing":
            return line.replace("cn2Label=Direction", "cn2Label=private-value")
        return line

    monkeypatch.setattr(Orchestrator, "render_line", corrupt)
    result = run(
        monkeypatch,
        capsys,
        "--intensity",
        "low",
        "--intensity",
        "high",
        "--window-seconds",
        "2000",
        code=1,
    )
    assert result["samples"] == 6 and result["blocked_samples"] == 1
    assert result["minimum_seconds"] is None and result["windows"] == []
    assert result["plans"][0]["verdict"] == "pass"
    failure = result["plans"][1]["profiles"]["paloalto"]
    assert failure["reason"] == "invalid_fields" and "stage_lines" not in failure


@pytest.mark.parametrize(
    "flags",
    [
        ["--seed", "-1"],
        ["--seed", "1337"],
        ["--intensity", "low", "--intensity", "low"],
        ["--vendor", "paloalto", "--vendor", "paloalto"],
        ["--window-seconds", "1", "--window-seconds", "1"],
        ["--window-seconds", "0", "--window-seconds", "2000"],
    ],
)
def test_no_silently_ignored_selections(monkeypatch, capsys, flags):
    assert "plans" not in run(monkeypatch, capsys, *flags, code=2)


def test_shortest_source_lines_are_strict_and_stable_at_ties():
    from tools.ips_sequence import _shortest

    hits = [(9, 2, 6), (1, 0, 1), (5, 0, 2), (5, 1, 3), (7, 1, 5), (7, 1, 4)]
    assert _shortest(hits, 3) == (4, (2, 4, 6))
    assert _shortest(hits[:4], 3) == (8, (1, 3, 6))


def test_gap_and_total_span_must_hold_on_the_same_lines(monkeypatch, capsys):
    ok = run(monkeypatch, capsys, "--max-gap-seconds", "560", "--window-seconds", "1061")
    assert ok["max_gap_seconds"] == 560
    for profile in ok["profiles"].values():
        assert profile["minimum_gap_seconds"] == 560
        assert profile["stage_lines"] == [5, 18, 28]
        assert profile["stage_gaps_seconds"] == [560, 501]
        assert profile["minimum_seconds"] == 1061
        assert profile["reverse_pairs"] == 1
    short = run(monkeypatch, capsys, "--max-gap-seconds", "559", "--window-seconds", "9999", code=1)
    for profile in short["profiles"].values():
        assert profile["reason"] == "gap_too_short"
        assert profile["minimum_gap_seconds"] == 560
        assert profile["minimum_seconds"] is None
        assert profile["ordered_pairs"] == 0 and profile["reverse_pairs"] == 1
        assert "stage_lines" not in profile and "stage_gaps_seconds" not in profile
    span = run(monkeypatch, capsys, "--max-gap-seconds", "560", "--window-seconds", "1060", code=1)
    assert all(p["reason"] == "window_too_short" for p in span["profiles"].values())


def test_common_window_requires_feasible_gaps_for_every_sample(monkeypatch, capsys):
    flags = [
        "--seed",
        "42",
        "--intensity",
        "low",
        "--intensity",
        "high",
        "--window-seconds",
        "1524",
    ]
    data = run(monkeypatch, capsys, *flags, "--max-gap-seconds", "769")
    assert data["minimum_seconds"] == 1524 and data["windows"][0]["matched_samples"] == 12
    for plan in data["plans"]:
        for profile in plan["profiles"].values():
            assert len(profile["stage_gaps_seconds"]) == plan["stages"] - 1
            assert max(profile["stage_gaps_seconds"]) <= 769
            assert sum(profile["stage_gaps_seconds"]) == profile["minimum_seconds"]
    blocked = run(monkeypatch, capsys, *flags, "--max-gap-seconds", "768", code=1)
    assert blocked["minimum_seconds"] is None and blocked["windows"] == []
    assert blocked["blocked_samples"] == 3
    assert blocked["plans"][2]["profiles"]["checkpoint"]["minimum_gap_seconds"] == 769


@pytest.mark.parametrize("gaps", [("0",), ("-1",), ("1", "2")])
def test_invalid_gap_limit(monkeypatch, capsys, gaps):
    flags = [flag for g in gaps for flag in ("--max-gap-seconds", g)]
    assert "profiles" not in run(monkeypatch, capsys, *flags, code=2)


def test_gap_limit_can_require_a_longer_sequence():
    from tools.ips_sequence import _shortest

    hits = [(0, 0, 1), (1, 1, 2), (7, 2, 3), (20, 0, 4), (24, 1, 5), (28, 2, 6)]
    assert _shortest(hits, 3) == (7, (1, 2, 3))
    assert _shortest(hits, 3, 4) == (8, (4, 5, 6))
    assert _shortest(hits, 3, 3) is None


def test_gap_search_matches_all_strict_subsequences():
    from itertools import pairwise, product
    from random import Random

    from tools.ips_sequence import _minimum_gap, _shortest

    rng = Random(1337)
    for stages in (3, 4, 5):
        for _ in range(50):
            hits = [(rng.randrange(12), s, i + 1) for i, s in enumerate(list(range(stages)) * 3)]
            choices = [[(t, line) for t, s, line in hits if s == i] for i in range(stages)]
            valid = {}
            for chain in product(*choices):
                gaps = [b[0] - a[0] for a, b in pairwise(chain)]
                if min(gaps) > 0:
                    valid[tuple(line for _, line in chain)] = (sum(gaps), max(gaps))
            if valid:
                assert _minimum_gap(hits, stages, min(valid.values())[0]) == min(
                    g for _, g in valid.values()
                )
            for limit in (1, 2, 3, 5, 10):
                expected = min((span for span, g in valid.values() if g <= limit), default=None)
                match = _shortest(hits, stages, limit)
                if expected is None:
                    assert match is None
                else:
                    assert match and match[0] == valid[match[1]][0] == expected
                    assert valid[match[1]][1] <= limit
