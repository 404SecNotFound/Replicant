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
"""Review whether one Check Point idle timeout can satisfy independent samples."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.core.orchestrator import Orchestrator
from tools import mapping_gaps

PAIR = ("--technique", "REP-014", "--technique", "REP-017")


def run(monkeypatch, capsys, *args, code=0, mode=True):
    def blocked(*args, **kwargs):
        pytest.fail("unexpected delivery")

    monkeypatch.setattr(Orchestrator, "run", blocked)
    options = ["--idle-review"] if mode else []
    monkeypatch.setattr(sys, "argv", ["mapping_gaps", *options, *args])
    assert mapping_gaps.main() == code
    result = capsys.readouterr()
    assert not result.err and all(s not in result.out for s in ("10.20.", "private-value", "CEF:"))
    data = json.loads(result.out)
    assert data["detection"] == data["delivery"] == "not_run"
    return data


def test_extra_seed_proves_a_real_conflict(monkeypatch, capsys):
    args = (*PAIR, "--seed", "1337", "--seed", "3", "--intensity", "low")
    data = run(monkeypatch, capsys, *args, code=1)
    assert data["reason"] == "conflicting_bounds" and data["interval"] is None
    assert data["native_session_id"] == "not_established"
    assert data["lower_bound"] == dict(
        technique="REP-014", seed=1337, intensity="low", lines=[1, 3], seconds=60
    )
    assert data["upper_bound"] == dict(
        technique="REP-017", seed=3, intensity="low", lines=[337, 343], seconds=59
    )
    assert len(data["samples"]) == 4
    assert all(len(s["plan_sha256"]) == 64 for s in data["samples"])


@pytest.mark.parametrize(
    ("timeout", "code", "issue"),
    [(59, 1, "too_short"), (60, 0, None), (1669, 0, None), (1670, 1, "too_long")],
)
def test_candidate_endpoints(monkeypatch, capsys, timeout, code, issue):
    data = run(monkeypatch, capsys, *PAIR, "--timeout-seconds", str(timeout), code=code)
    assert data["interval"] == dict(min_seconds=60, max_seconds=1669)
    assert data["reason"] == issue
    assert data["verdict"] == ("incompatible" if issue else "compatible")
    assert sum(s["accepts_timeout"] is False for s in data["samples"]) == int(bool(issue))


def test_cross_product_includes_unconstrained_samples(monkeypatch, capsys):
    data = run(
        monkeypatch,
        capsys,
        *PAIR,
        "--seed",
        "42",
        "--seed",
        "1337",
        "--intensity",
        "low",
        "--intensity",
        "medium",
    )
    assert data["interval"] == dict(min_seconds=60, max_seconds=909)
    assert (
        len(data["samples"]) == 8
        and sum(s["status"] == "unconstrained" for s in data["samples"]) == 1
    )
    assert data["upper_bound"]["seed"] == 42 and data["upper_bound"]["intensity"] == "medium"
    assert data["lower_bound"]["intensity"] == "low"
    assert all(s["accepts_timeout"] is None for s in data["samples"])


def test_no_upper_bound_without_reuse(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--technique", "REP-014")
    assert data["interval"] == dict(min_seconds=60, max_seconds=None)
    assert data["upper_bound"] is None


@pytest.mark.parametrize("technique", ["REP-043", "REP-015"])
def test_absent_or_unexercised_gap_cannot_pass(monkeypatch, capsys, technique):
    data = run(monkeypatch, capsys, "--technique", technique, code=2)
    assert data["verdict"] == "inconclusive" and data["interval"] is None


@pytest.mark.parametrize("reason", ["invalid", "impossible", "truncated"])
def test_bad_later_sample_never_leaves_a_usable_interval(monkeypatch, capsys, reason):
    original = Orchestrator.build_plan

    def change(self, request):
        plan = original(self, request)
        if request.seed == 42:
            if reason == "invalid":
                plan.events[0].eventtime += 180
            elif reason == "impossible":
                plan.events[2].spt = 1000
            else:
                plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    data = run(
        monkeypatch,
        capsys,
        "--technique",
        "REP-014",
        "--seed",
        "1337",
        "--seed",
        "42",
        code=1 if reason == "impossible" else 2,
    )
    assert data.get("interval") is None
    if reason != "truncated":
        assert data["samples"][1]["status"] == reason and data["samples"][1]["first_fault_line"]
    else:
        assert "samples" not in data


@pytest.mark.parametrize(
    "flags",
    [
        ("--timeout-seconds", "-1"),
        ("--seed", "1", "--seed", "1"),
        ("--vendor", "fortigate"),
        ("--intensity", "low", "--intensity", "low"),
    ],
)
def test_reject_invalid_scope(monkeypatch, capsys, flags):
    report = run(monkeypatch, capsys, *PAIR, *flags, code=2)
    assert "samples" not in report


@pytest.mark.parametrize(
    "flags", [("--seed", "3", "--seed", "1337"), ("--intensity", "medium", "--intensity", "low")]
)
def test_ordinary_priority_review_cannot_silently_discard_samples(monkeypatch, capsys, flags):
    data = run(monkeypatch, capsys, *PAIR, *flags, code=2, mode=False)
    assert "priorities" not in data


def test_ci_checks_a_common_interval_and_known_conflict():
    path = Path(__file__).parents[1] / ".github" / "workflows" / "offline-regression.yml"
    steps = yaml.safe_load(path.read_text())["jobs"]["regression"]["steps"]
    [step] = [s for s in steps if "--idle-review" in s.get("run", "")]
    assert "conflicting_bounds" in step["run"] and "--timeout-seconds" in step["run"]
    assert not step.get("continue-on-error") and "if" not in step
