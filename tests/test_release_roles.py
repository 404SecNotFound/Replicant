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
"""Enforce per-role false alert budgets on verified synthetic release evidence."""

import pytest

from tests.test_release_readiness import benchmark as benchmark
from tests.test_release_readiness import packet as packet
from tests.test_release_readiness import run

ROLE = "--max-role-alerts"


@pytest.mark.parametrize("limit", [5, 6])
def test_persistent_role_noise_can_block_an_unchanged_release(packet, monkeypatch, capsys, limit):
    code, report = run(
        packet,
        monkeypatch,
        capsys,
        extra=(
            ROLE,
            "scheduled_service",
            str(limit),
            ROLE,
            "workstation",
            "0",
            ROLE,
            "below_minimum",
            "0",
            "--max-positive-repeats",
            "0",
        ),
    )
    passed = limit == 6
    assert code == (0 if passed else 1)
    assert report["verdict"] == ("offline_pass" if passed else "blocked")
    assert (report["expires_at"] is not None) == passed
    assert report["failed"] == ([] if passed else ["role:scheduled_service"])
    assert report["role_limits"] == dict(scheduled_service=limit, workstation=0, below_minimum=0)
    rules = report["rules"]
    assert not rules["regression"] and rules["positive_checks"]["positive_repeats"]["passed"]
    assert rules["role_checks"] == {
        "scheduled_service": dict(maximum=limit, observed=6, passed=passed),
        "below_minimum": dict(maximum=0, observed=0, passed=True),
        "workstation": dict(maximum=0, observed=0, passed=True),
    }


def test_role_checks_cannot_relax_other_requirements(packet, monkeypatch, capsys):
    code, report = run(
        packet,
        monkeypatch,
        capsys,
        rule="noisy",
        limit=6,
        parser=False,
        extra=(ROLE, "scheduled_service", "6", ROLE, "below_minimum", "1"),
    )
    assert code == 1 and "parser" in report["untested"]
    assert report["failed"] == ["rule_regression", "false_alerts", "role:below_minimum"]
    assert report["rules"]["role_checks"]["below_minimum"]["observed"] == 6


@pytest.mark.parametrize("rule,age", [("incomplete", 0), (None, 0), ("unchanged", 30 * 86400 + 1)])
def test_unavailable_rules_do_not_earn_zeroes(packet, monkeypatch, capsys, rule, age):
    code, report = run(
        packet, monkeypatch, capsys, rule=rule, age=age, extra=(ROLE, "workstation", "0")
    )
    assert code == 2 and "rules" in report["untested"]
    assert report["role_limits"] == {"workstation": 0}
    assert "rules" not in report and not report["failed"]


@pytest.mark.parametrize(
    "options",
    [
        ("private-value", "0"),
        ("callback", "0"),
        ("minimum", "0"),
        ("workstation", "-1"),
        ("workstation", "1.0"),
        ("workstation", "１"),
        ("workstation", "0", ROLE, "workstation", "6"),
    ],
)
def test_invalid_role_policy_stops_before_plan_review(packet, monkeypatch, capsys, options):
    from tools import release_readiness

    monkeypatch.setattr(release_readiness, "_plan", lambda *a: pytest.fail("read a pack"))
    code, report = run(packet, monkeypatch, capsys, extra=(ROLE, *options))
    assert code == 2 and "policy" in report["untested"]
    assert "role_limits" not in report and "rules" not in report


def test_omitting_limits_preserves_original_shape(packet, monkeypatch, capsys):
    code, report = run(packet, monkeypatch, capsys)
    assert code == 0 and "role_limits" not in report and "role_checks" not in report["rules"]
