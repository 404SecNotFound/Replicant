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
"""Check an inclusive pilot sign-off time without making older evidence fresh."""

import json

import pytest

from tests.test_rep001_limits import ENDED, NOW, change
from tests.test_rep001_limits import check as check
from tools import rep001_pilot

AGE = ("--max-days", "1")
THROUGH = "--valid-through"
LAST = ENDED + 86400


@pytest.mark.parametrize("until,short", [(NOW, 0), (LAST, 0), (LAST + 1, 1), (LAST + 45, 45)])
def test_first_run_limits_sign_off_even_with_a_later_query(check, tmp_path, until, short):
    change(tmp_path, "negative", lambda data: data.update(observed_through=NOW))
    data = check(*AGE, THROUGH, str(until), code=2 if short else 0)
    assert data["checks"]["sign_off"] == dict(
        valid_through=until, short_by_seconds=short, covered=not short
    )
    assert data["measured_verdict"] == "pass"
    assert data["checks"]["age"]["status"] == "current"
    assert data["checks"]["age"]["expires_at"] == LAST + 1


def test_early_expiry_cannot_downgrade_current_alert_failure(check):
    data = check(*AGE, THROUGH, str(LAST + 1), "--max-delay-seconds", "2", code=1)
    assert data["checks"]["delay_seconds"]["passed"] is False
    assert data["checks"]["sign_off"]["covered"] is False
    assert data["measured_verdict"] == "pass"


def test_incomplete_pair_has_no_projection(check, tmp_path):
    change(tmp_path, "negative", lambda data: data.update(complete=False))
    data = check(*AGE, THROUGH, str(LAST), code=2)
    assert data["checks"]["sign_off"] == dict(
        valid_through=LAST, short_by_seconds=None, covered=None
    )


def test_missed_positive_remains_failed(check, tmp_path):
    change(tmp_path, "positive", lambda data: data.update(alerts=[]))
    data = check(*AGE, THROUGH, str(LAST + 1), code=1)
    assert data["measured_verdict"] == "fail"
    assert data["checks"]["sign_off"]["short_by_seconds"] == 1


def test_redacted_actions_show_shortfall_without_absolute_clocks_or_ids(check):
    data = check(*AGE, THROUGH, str(LAST + 3), "--max-delay-seconds", "2", "--actions-only", code=1)
    assert [row["code"] for row in data["actions"]] == ["renew_before_sign_off", "delay_seconds"]
    assert data["actions"][0]["short_by_seconds"] == 3
    assert not any(
        s in json.dumps(data) for s in [str(LAST + 3), str(ENDED), "RUN-", "fixture", "sha256"]
    )


def test_already_expired_pair_needs_only_one_refresh(check):
    data = check(*AGE, THROUGH, str(LAST + 30), "--actions-only", now=LAST + 1, code=2)
    assert [row["code"] for row in data["actions"]] == ["refresh"]


@pytest.mark.parametrize(
    "options",
    [
        (THROUGH, str(NOW)),
        (*AGE, THROUGH, str(NOW - 1)),
        (*AGE, THROUGH, str(NOW), THROUGH, str(LAST)),
    ],
)
def test_policy_checked_before_private_inputs(check, monkeypatch, options):
    monkeypatch.setattr(rep001_pilot, "review", lambda *a, **kw: pytest.fail("opened evidence"))
    data = check(*options, code=2)
    assert data["stage"] == "limits" and "checks" not in data


def test_age_by_itself_keeps_previous_shape(check):
    assert set(check(*AGE)["checks"]) == {"age"}
