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
"""Show false alert limits in both private reports without changing the lab outcome."""

import json
import time

import pytest

from tests.test_validation_report import examples as examples
from tests.test_validation_report import run
from tools import specificity

ROLE = "--max-role-alerts"
TITLE = "False alert limits by role"
ADVICE = "Review false alerts above the limits for"


def review(root, examples, monkeypatch, capsys, *options, case="unchanged", age=0):
    return run(
        root,
        root / "report",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / (case + ".json"),
        "--rules-observed-at",
        int(time.time()) - age,
        int(time.time()),
        *options,
    )


@pytest.mark.parametrize("maximum,result", [(6, "Within limit"), (5, "Exceeded")])
def test_unchanged_service_noise_and_measured_zero(
    tmp_path, examples, monkeypatch, capsys, maximum, result
):
    pages = review(
        tmp_path,
        examples,
        monkeypatch,
        capsys,
        ROLE,
        "scheduled_service",
        maximum,
        ROLE,
        "workstation",
        0,
        "--max-false-alerts",
        6,
    )
    for page in pages:
        assert "No relative regression" in page and TITLE in page
        assert "<td>False alerts</td><td>6</td><td>6</td><td>Within limit" in page
        assert (
            f"<td>scheduled_service</td><td>6</td><td>6</td><td>{maximum}</td><td>{result}" in page
        )
        assert "<td>workstation</td><td>0</td><td>0</td><td>0</td><td>Within limit" in page
        assert (ADVICE + " scheduled_service." in page) == (maximum == 5)
        assert "Lab rule outcome</dt><dd>Not measured" in page
    assert "below_minimum" not in pages[0] and "below_minimum" in pages[1]


def test_two_roles_exceed_limits_without_an_overall_limit(tmp_path, examples, monkeypatch, capsys):
    for page in review(
        tmp_path,
        examples,
        monkeypatch,
        capsys,
        ROLE,
        "scheduled_service",
        5,
        ROLE,
        "below_minimum",
        0,
        case="noisy",
    ):
        assert "<h3>Regression</h3>" in page
        assert "<td>below_minimum</td><td>0</td><td>6</td><td>0</td><td>Exceeded" in page
        assert ADVICE + " below_minimum, scheduled_service." in page


def test_count_extra_alert_on_the_same_service(tmp_path, examples, monkeypatch, capsys):
    src = next(
        c["src"] for c in specificity.dataset(1337)[1]["cases"] if c["role"] == "scheduled_service"
    )
    data = json.loads((examples / "unchanged.json").read_bytes())
    data["alerts"].append(
        dict(next(a for a in data["alerts"] if a["src"] == src), alert_id="private-value")
    )
    (tmp_path / "repeat.json").write_text(json.dumps(data))
    (tmp_path / "reference.json").write_bytes((examples / "reference.json").read_bytes())
    for page in review(
        tmp_path, tmp_path, monkeypatch, capsys, ROLE, "scheduled_service", 6, case="repeat"
    ):
        assert "<td>scheduled_service</td><td>6</td><td>7</td><td>6</td><td>Exceeded" in page


@pytest.mark.parametrize(
    "case,age", [("unchanged", 31 * 86400), ("unchanged", -86400), ("incomplete", 0)]
)
def test_no_limit_values_for_unusable_exports(tmp_path, examples, monkeypatch, capsys, case, age):
    for page in review(
        tmp_path, examples, monkeypatch, capsys, ROLE, "workstation", 0, case=case, age=age
    ):
        assert TITLE not in page and ADVICE not in page and "Within limit" not in page


@pytest.mark.parametrize(
    "flags",
    [
        ("private-value", 1),
        ("scheduled_service", -1),
        ("workstation", "0.5"),
        ("scheduled_service", 1, ROLE, "scheduled_service", 9),
    ],
)
def test_invalid_policy_rejected_even_for_undated_exports(
    tmp_path, examples, monkeypatch, capsys, flags
):
    out = tmp_path / "report"
    run(
        tmp_path,
        out,
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "unchanged.json",
        ROLE,
        *flags,
        expected=2,
    )
    assert not out.exists()


def test_role_limit_needs_rule_exports(tmp_path, monkeypatch, capsys):
    out = tmp_path / "report"
    run(tmp_path, out, monkeypatch, capsys, ROLE, "scheduled_service", 5, expected=2)
    assert not out.exists()


def test_without_role_limits_keep_analyst_only_counts(tmp_path, examples, monkeypatch, capsys):
    brief, detail = review(tmp_path, examples, monkeypatch, capsys)
    assert TITLE not in brief + detail and ADVICE not in brief + detail
    assert "scheduled_service" not in brief and "scheduled_service" in detail
