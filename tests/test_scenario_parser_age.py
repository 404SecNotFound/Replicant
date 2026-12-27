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
"""Keep stale and widely separated parser observations out of current comparisons."""

import json
import sys

import pytest

from replicant.config.settings import VENDORS
from tests.test_scenario_compare import local as local
from tools import scenario_compare
from tools.coverage_snapshot import DAY

NOW = 1800000000


def times(**changes):
    clocks = dict.fromkeys(VENDORS, NOW)
    clocks.update(changes)
    return [
        value for name in reversed(VENDORS) for value in ("--observed-at", name, str(clocks[name]))
    ]


@pytest.fixture
def compare(tmp_path, monkeypatch, capsys, local):
    def check(*options, broken=False, scenario="SCEN-005"):
        args = ["scenario_compare", "--scenario", scenario]
        for vendor in VENDORS:
            path = tmp_path / (vendor + ".json")
            data = json.loads(local[scenario][vendor])
            data.update(parser="private-value", parser_revision="private-version")
            if broken and vendor == "checkpoint":
                data["events"].pop()
            path.write_text(json.dumps(data))
            args.extend(["--export", vendor, str(path)])
        monkeypatch.setattr(sys, "argv", args + list(map(str, options)))
        monkeypatch.setattr("time.time", lambda: NOW)
        capsys.readouterr()
        code = scenario_compare.main()
        output = capsys.readouterr()
        assert not output.err and not any(
            v in output.out for v in ("private", str(tmp_path), "10.20.")
        )
        report = json.loads(output.out)
        assert report["detection"] == report["delivery"] == "not_run"
        return code, report

    return check


@pytest.mark.parametrize("offset", [0, 1])
def test_profile_clocks_follow_names_and_keep_all_ties(compare, offset):
    oldest = NOW - DAY - offset
    code, data = compare("--max-days", 1, *times(paloalto=oldest, fortigate=oldest))
    assert code == (2 if offset else 0)
    assert data["measured_verdict"] == "pass" and data["verdict"] == (
        "inconclusive" if offset else "pass"
    )
    age = data["age"]
    assert age["expires_first"] == ["fortigate", "paloalto"]
    assert age["expires_at"] == oldest + DAY + 1
    assert age["inputs"]["checkpoint"]["status"] == "current"
    assert age["inputs"]["paloalto"]["status"] == ("stale" if offset else "current")
    assert age["status"] == ("stale" if offset else "current")
    assert age["skew_seconds"] == DAY + offset and age["max_skew_seconds"] is None


@pytest.mark.parametrize("skew,limit,exit_code", [(0, 0, 0), (60, 60, 0), (61, 60, 2), (1, 0, 2)])
def test_individually_fresh_exports_can_span_different_reviews(compare, skew, limit, exit_code):
    code, data = compare(
        "--max-days",
        30,
        "--max-skew-seconds",
        limit,
        *times(checkpoint=NOW - skew),
        scenario="SCEN-004",
    )
    assert code == exit_code and data["measured_verdict"] == "pass"
    assert data["age"]["status"] == ("current" if code == 0 else "skew_exceeded")
    assert data["age"]["skew_seconds"] == skew and data["age"]["max_skew_seconds"] == limit
    assert all(record["status"] == "current" for record in data["age"]["inputs"].values())


def test_expired_fault_is_still_actionable(compare):
    code, data = compare("--max-days", 1, *times(checkpoint=NOW - DAY - 1), broken=True)
    assert code == 1 and data["measured_verdict"] == data["verdict"] == "fail"
    assert data["age"]["status"] == "stale"
    assert data["remediation"][0]["vendor"] == "checkpoint"


@pytest.mark.parametrize(
    "options",
    [
        ["--max-days", 1],
        times(),
        ["--max-skew-seconds", 1],
        ["--max-days", 1, *times()[:-3]],
        ["--max-days", 1, *times(), "--observed-at", "fortigate", NOW],
        ["--max-days", 1, *times()[:-3], "--observed-at", "private-name", NOW],
        ["--max-days", 1, *times(checkpoint="private-value")],
        ["--max-days", 1, *times(paloalto=0)],
        ["--max-days", 1, *times(fortigate=NOW + 1)],
        ["--max-days", 0, *times()],
        ["--max-days", 1, "--max-skew-seconds", -1, *times()],
        ["--max-days", 1, "--max-days", 2, *times()],
        ["--max-days", 1, "--max-skew-seconds", 2, "--max-skew-seconds", 3, *times()],
        ["--seed", 1337, "--seed", 42],
        ["--scenario", "SCEN-004"],
    ],
)
def test_bad_clocks_or_ambiguous_scope_prevent_grading(compare, options, monkeypatch):
    monkeypatch.setattr(scenario_compare, "compare", lambda *a: pytest.fail("opened exports"))
    code, data = compare(*options)
    assert code == 2 and data["verdict"] == "inconclusive" and "profiles" not in data


def test_without_age_policy_keeps_undated_report(compare):
    code, data = compare()
    assert code == 0 and "age" not in data and "measured_verdict" not in data
