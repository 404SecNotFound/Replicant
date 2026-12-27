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
"""Spend a bounded renewal budget on the earliest passing plan or receipt."""

import pytest
import yaml

from tests.test_scorecard import check, ended
from tests.test_scorecard_matrix import pack
from tools import scorecard
from tools.coverage_snapshot import DAY
from tools.regression import Suite

NOW = 1800000000
FOCUS = ["--technique", "REP-011", "--technique", "REP-018", "--technique", "REP-001"]


def row(tid, seconds, *, tier="ingest", status="pass", stale=False):
    return dict(
        technique=tid,
        seed=1337,
        intensity="low",
        tier=tier,
        run=f"{tid}-{tier}",
        transport="udp" if tier == "ingest" else "none",
        reason=None,
        generated="pass",
        received=status,
        stale=["age"] if stale else [],
        ended=NOW - 30 * DAY + seconds - 1,
    )


@pytest.fixture
def review(tmp_path, monkeypatch, capsys):
    def run(runs, vendor="all", limit=2, invalid=0, code=1):
        def snapshot(directory, profile, *args, **kwargs):
            return dict(
                pilot=dict(parsed="not_run", alerted="not_run"),
                invalid=invalid,
                runs=runs.get(profile, []),
            )

        monkeypatch.setattr(scorecard, "snapshot", snapshot)
        path = tmp_path / "renew.yaml"
        data = check(
            tmp_path,
            monkeypatch,
            capsys,
            *FOCUS,
            "--vendor",
            vendor,
            "--transport",
            "udp",
            "--warn-days",
            "2",
            "--expiring-only",
            "--limit",
            str(limit),
            "--write-suite",
            str(path),
            now=NOW,
            code=code,
        )
        suite = Suite.model_validate(yaml.safe_load(path.read_bytes())) if path.exists() else None
        return data, suite

    return run


def test_across_profiles_earliest_receipt_beats_newer_plan_and_missing_work(review):
    data, suite = review(
        {
            "fortigate": [row("REP-001", 5000)],
            "paloalto": [row("REP-018", 300), row("REP-018", 3 * DAY, tier="plan")],
            "checkpoint": [row("REP-011", 900)],
        }
    )
    assert data["totals"] == {"expiring": 3, "missing_plan": 6}
    assert [c.id for c in suite.cases] == ["REP-018-paloalto", "REP-011-checkpoint"]
    assert all(c.tier == "ingest" and c.transport == "udp" and c.seed == 1337 for c in suite.cases)
    assert data["suite"]["remaining"] == 1
    assert data["suite"]["next_deferred_expiry"] == NOW + 5000
    assert data["suite"]["renewals"] == [
        {"case": "REP-018-paloalto", "expires_at": NOW + 300},
        {"case": "REP-011-checkpoint", "expires_at": NOW + 900},
    ]


def test_ties_use_technique_then_profile_order(review):
    data, suite = review(
        {
            v: [row("REP-011", 2 * DAY), row("REP-001", 2 * DAY)]
            for v in ("checkpoint", "fortigate", "paloalto")
        },
        limit=4,
    )
    assert [c.id for c in suite.cases] == [
        "REP-001-fortigate",
        "REP-001-paloalto",
        "REP-001-checkpoint",
        "REP-011-fortigate",
    ]
    assert data["suite"]["next_deferred_expiry"] == NOW + 2 * DAY


def test_one_vendor_omits_failures_and_uses_deadline_order(review):
    data, suite = review(
        {"fortigate": [row("REP-001", 1, status="fail"), row("REP-011", 600), row("REP-018", 1)]},
        vendor="fortigate",
    )
    assert [c.technique for c in suite.cases] == ["REP-018", "REP-011"]
    assert data["totals"] == {"failed": 1, "expiring": 2}
    assert data["suite"]["next_deferred_expiry"] is None


def test_no_automatic_renewal_of_stale_partial_or_current_checks(review):
    data, suite = review(
        {
            "fortigate": [
                row("REP-011", 0, stale=True),
                row("REP-001", 300, tier="plan"),
                row("REP-018", 2 * DAY + 1),
            ]
        },
        vendor="fortigate",
    )
    assert suite is None and data["suite"]["status"] == "empty"
    assert data["suite"]["remaining"] == 0


@pytest.mark.parametrize("vendor", ["all", "fortigate"])
def test_invalid_pack_withholds_dates_and_yaml(review, vendor):
    data, suite = review({"fortigate": [row("REP-011", 900)]}, vendor=vendor, invalid=1, code=2)
    assert suite is None and data["suite"] == dict(status="withheld", cases=0)


@pytest.mark.parametrize(
    "options", [[], ["--warn-days", "2"], ["--write-suite"], ["--warn-days", "0", "--write-suite"]]
)
def test_requires_warning_window_and_destination(tmp_path, monkeypatch, capsys, options):
    path = tmp_path / "unused.yaml"
    if "--write-suite" in options:
        options = [*options, str(path)]
    data = check(tmp_path, monkeypatch, capsys, "--expiring-only", *options, code=2)
    assert data["verdict"] == "inconclusive" and not path.exists()


def test_actual_tcp_receipt_renews_both_checks(tmp_path, monkeypatch, capsys):
    receipt = pack(tmp_path, "checkpoint", "tcp")
    target = tmp_path / "renew.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        "--technique",
        "REP-011",
        "--vendor",
        "all",
        "--warn-days",
        "1",
        "--max-days",
        "2",
        "--expiring-only",
        "--write-suite",
        str(target),
        now=ended(receipt) + DAY + 1,
    )
    assert data["suite"]["renewals"] == [
        dict(case="REP-011-checkpoint", expires_at=ended(receipt) + 2 * DAY + 1)
    ]
    [case] = Suite.model_validate(yaml.safe_load(target.read_text())).cases
    assert case.transport == "tcp" and case.tier == "ingest"
