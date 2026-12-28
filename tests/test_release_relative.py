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
"""Check increases for each positive detected by both REP-001 revisions."""

import json

import pytest

from tests.test_release_readiness import benchmark as benchmark
from tests.test_release_readiness import packet as packet
from tests.test_release_readiness import run
from tools import specificity as sp

DELAY = "--max-delay-increase"
REPEATS = "--max-extra-repeats"


def change(packet, folder, edit):
    pack, bench = packet
    truth = sp.dataset(1337)[1]
    positive = {c["src"] for c in truth["cases"] if c["positive"]}
    for name in ("reference", "unchanged"):
        data = json.loads((bench / (name + ".json")).read_bytes())
        alerts = data["alerts"]
        hits = [a for a in alerts if a["src"] in positive]
        edit(name, alerts, hits)
        (folder / (name + ".json")).write_text(json.dumps(data))
    return pack, folder


@pytest.mark.parametrize("maximum,code", [(4, 1), (5, 0)])
def test_one_slowdown_can_fail_even_when_another_case_improves_and_absolute_checks_pass(
    packet, tmp_path, monkeypatch, capsys, maximum, code
):
    def edit(name, alerts, hits):
        if name == "reference":
            hits[0]["fired_at"] -= 5
        else:
            hits[1]["fired_at"] -= 10

    status, data = run(
        change(packet, tmp_path, edit),
        monkeypatch,
        capsys,
        extra=(DELAY, str(maximum), "--max-delay-seconds", "1369"),
    )
    assert status == code and data["failed"] == (["delay_increase"] if code else [])
    assert not data["rules"]["regression"]
    assert data["rules"]["positive_checks"]["delay_seconds"]["passed"]
    assert data["rules"]["relative_checks"] == {
        "delay_increase": dict(
            maximum=maximum, observed=5, evaluated=12, exceeded=code, passed=not code
        )
    }


@pytest.mark.parametrize("limit,code", [(0, 1), (1, 0)])
def test_check_extra_repeats_separately_from_existing_repeats(
    packet, tmp_path, monkeypatch, capsys, limit, code
):
    def edit(name, alerts, hits):
        alerts.append(dict(hits[0], alert_id="private-value-existing"))
        if name == "unchanged":
            alerts.append(dict(hits[0], alert_id="private-value-new"))

    status, data = run(
        change(packet, tmp_path, edit),
        monkeypatch,
        capsys,
        extra=(REPEATS, str(limit), "--max-positive-repeats", "2"),
    )
    assert status == code and data["failed"] == (["extra_repeats"] if code else [])
    assert data["rules"]["relative_checks"]["extra_repeats"] == dict(
        maximum=limit, observed=1, evaluated=12, exceeded=code, passed=not code
    )
    assert data["rules"]["positive_checks"]["positive_repeats"]["observed"] == 2


def test_recovered_positive_only_counts_toward_candidate_check(
    packet, tmp_path, monkeypatch, capsys
):
    def edit(name, alerts, hits):
        if name == "reference":
            alerts.remove(hits[0])
        else:
            alerts.append(dict(hits[0], alert_id="private-value"))

    code, data = run(
        change(packet, tmp_path, edit),
        monkeypatch,
        capsys,
        extra=(REPEATS, "0", "--max-positive-repeats", "0"),
    )
    assert code == 1 and data["failed"] == ["positive_repeats"]
    assert data["rules"]["relative_checks"]["extra_repeats"] == dict(
        maximum=0, observed=0, evaluated=11, exceeded=0, passed=True
    )


@pytest.mark.parametrize("known_failure", [False, True])
def test_no_shared_alerts_cannot_grant_a_pass(packet, tmp_path, monkeypatch, capsys, known_failure):
    def edit(name, alerts, hits):
        if name == "reference" or known_failure:
            alerts[:] = [a for a in alerts if a not in hits]

    code, data = run(
        change(packet, tmp_path, edit), monkeypatch, capsys, extra=(REPEATS, "0", DELAY, "0")
    )
    assert code == (1 if known_failure else 2)
    assert data["failed"] == (["missed_positives"] if known_failure else [])
    assert set(data["untested"]) == {"extra_repeats", "delay_increase"}
    for measure in data["rules"]["relative_checks"].values():
        assert measure == dict(maximum=0, observed=None, evaluated=0, exceeded=0, passed=None)


def test_one_increase_still_blocks_with_untested_parser_and_multiple_policies(
    packet, tmp_path, monkeypatch, capsys
):
    def edit(name, alerts, hits):
        if name == "reference":
            hits[0]["fired_at"] -= 2
        else:
            alerts.append(dict(hits[1], alert_id="private-value"))

    code, data = run(
        change(packet, tmp_path, edit),
        monkeypatch,
        capsys,
        parser=False,
        extra=(DELAY, "0", REPEATS, "0", "--max-role-alerts", "scheduled_service", "5"),
    )
    assert code == 1 and set(data["failed"]) == {
        "role:scheduled_service",
        "delay_increase",
        "extra_repeats",
    }
    assert "parser" in data["untested"] and data["expires_at"] is None


def test_stale_rule_pair_is_not_a_measured_zero(packet, monkeypatch, capsys):
    code, data = run(packet, monkeypatch, capsys, age=31 * 86400, extra=(DELAY, "0", REPEATS, "0"))
    assert code == 2 and "rules" not in data and "rules" in data["untested"]


@pytest.mark.parametrize("flag", [DELAY, REPEATS])
@pytest.mark.parametrize("repeat", [False, True])
def test_invalid_relative_limits_stop_before_grading(packet, monkeypatch, capsys, flag, repeat):
    opts = (flag, "0", flag, "1") if repeat else (flag, "-1")
    code, data = run(packet, monkeypatch, capsys, extra=opts)
    assert code == 2 and "policy" in data["untested"] and "rules" not in data


def test_original_release_output_is_unchanged(packet, monkeypatch, capsys):
    code, data = run(packet, monkeypatch, capsys)
    assert code == 0 and "relative_checks" not in data["rules"]
