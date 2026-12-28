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
"""Apply absolute noise limits on each sample, including unchanged false alerts."""

import pytest

from tests.test_panel_age import EDGE, NOW, stamp
from tests.test_rule_panel import change
from tests.test_rule_panel import pairs as pairs
from tests.test_rule_panel import run as run
from tests.test_rule_panel import samples as samples
from tools import specificity as sp

LIMIT = "--max-role-alerts"


@pytest.mark.parametrize("maximum,code", [(6, 0), (5, 1)])
def test_budget_checked_separately_even_when_total_passes(run, pairs, samples, maximum, code):
    change(pairs[1343][1], alerts=samples[1343][0].model_dump()["alerts"])
    status, data = run(
        "--max-false-alerts",
        "6",
        LIMIT,
        "scheduled_service",
        str(maximum),
        LIMIT,
        "workstation",
        "0",
        seeds=(1343, 1337),
    )
    assert status == code and data["detection"] == "not_run"
    assert data["role_limits"] == {"scheduled_service": maximum, "workstation": 0}
    noisy, quiet = data["samples"]
    assert noisy["role_checks"] == {
        "scheduled_service": dict(maximum=maximum, observed=6, passed=code == 0),
        "workstation": dict(maximum=0, observed=0, passed=True),
    }
    assert noisy["failed"] == (["role:scheduled_service"] if code else [])
    assert quiet["role_checks"]["scheduled_service"]["observed"] == 0
    assert quiet["verdict"] == "pass" and data["totals"]["candidate_false_alerts"] == 6


def test_shift_between_roles_and_repeats_remain_visible_even_on_flat_pair(run, pairs, samples):
    _, truth = sp.dataset(1343)
    case = next(c for c in truth["cases"] if c["role"] == "below_minimum")
    fields = {k: case[k] for k in ("src", "dst", "dpt")}
    alerts = samples[1343][0].model_dump()["alerts"]
    services = {c["src"] for c in truth["cases"] if c["role"] == "scheduled_service"}
    alerts = [a for a in alerts if a["src"] not in sorted(services)[:2]]
    alerts.extend(
        dict(alert_id=name, fired_at=sp.END - 1, **fields) for name in ("first", "repeat")
    )
    for file in pairs[1343]:
        change(file, alerts=alerts)
    status, data = run(
        "--max-false-alerts", "6", LIMIT, "below_minimum", "1", LIMIT, "scheduled_service", "3"
    )
    row = data["samples"][1]
    assert status == 1 and row["fewer_false_alerts"] == 0 and row["candidate_false_alerts"] == 6
    assert row["role_checks"]["below_minimum"] == dict(maximum=1, observed=2, passed=False)
    assert row["failed"] == ["role:below_minimum", "role:scheduled_service"]


def test_report_regression_reduction_and_role_violations_together(run, pairs, samples):
    change(pairs[1343][1], alerts=samples[1343][0].model_dump()["alerts"])
    code, data = run(
        "--max-false-alerts", "5", "--min-fewer-false-alerts", "1", LIMIT, "scheduled_service", "0"
    )
    assert code == 1
    assert data["samples"][1]["failed"] == ["regression", "reduction", "role:scheduled_service"]


def test_stale_role_failure_remains_measured(run, pairs, samples, monkeypatch):
    monkeypatch.setattr("time.time", lambda: NOW)
    change(pairs[1343][1], alerts=samples[1343][0].model_dump()["alerts"])
    dates = ["--max-days", "1", *stamp(), *stamp(1343, EDGE - 1)]
    code, data = run(*dates, LIMIT, "scheduled_service", "5")
    assert code == 1 and data["age"]["status"] == "stale"
    assert data["samples"][1]["measured_verdict"] == data["verdict"] == "fail"
    assert run(*dates, LIMIT, "scheduled_service", "6")[0] == 2


@pytest.mark.parametrize(
    "flags",
    [
        ["callback", "1"],
        ["minimum", "0"],
        ["private-role", "1"],
        ["", "0"],
        ["workstation", "0", LIMIT, "workstation", "1"],
        *[["workstation", raw] for raw in ("-1", "1.0", "1_0", "１", "", "9" * 4500)],
    ],
)
def test_bad_policy_does_not_open_exports(run, monkeypatch, flags):
    monkeypatch.setattr(sp, "_read_export", lambda *_: pytest.fail("read file"))
    code, data = run(LIMIT, *flags)
    assert code == 2 and "samples" not in data and "totals" not in data


@pytest.mark.parametrize("update", [{"complete": False}, {"events": []}])
def test_partial_evidence_is_never_a_measured_zero(run, pairs, update):
    change(pairs[1343][1], **update)
    code, data = run(LIMIT, "workstation", "0")
    assert code == 2 and "samples" not in data and "totals" not in data


def test_no_limits_preserves_original_report(run):
    code, data = run()
    assert code == 0 and "role_limits" not in data
    assert all("role_checks" not in row for row in data["samples"])
