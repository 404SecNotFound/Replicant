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
"""Check actual observation dates for one scenario parser and its revisions."""

import json
import time

import pytest

from tests.test_scenario_check import invoke
from tools import scenario_check

NOW = 1800000000
EDGE = NOW - 86400
OBS = "--observed-at"
DAYS = "--max-days"
SKEW = "--max-skew-seconds"


@pytest.fixture(scope="module")
def exports(tmp_path_factory):
    root = tmp_path_factory.mktemp("private-value") / "fixture"
    scenario_check.check("fortigate", 1337, root, None, "SCEN-005")
    clean = json.loads((root / "local.json").read_bytes())
    before = root / "before"
    before.write_text(json.dumps(dict(clean, parser_revision="v1")))
    clean["events"][215]["fields"].pop("tunnelip")
    (root / "broken").write_text(json.dumps(clean))
    return root


@pytest.fixture
def grade(exports, monkeypatch, capsys):
    monkeypatch.setattr(time, "time", lambda: NOW)

    def check(*flags, pair=True, broken=False):
        path = exports / ("broken" if broken else "local.json")
        options = ["--compare", exports / "before", path] if pair else ["--export", path]
        return invoke(monkeypatch, capsys, *options, *flags)

    return check


@pytest.mark.parametrize("offset,code", [(0, 0), (-1, 2)])
def test_single_export_uses_observation_not_file_time(grade, offset, code):
    status, data = grade(DAYS, 1, OBS, EDGE + offset, pair=False)
    assert status == code and data["measured_verdict"] == "pass"
    assert data["age"]["expires_first"] == ["export"]
    assert data["age"]["expires_at"] == NOW + 1 + offset
    assert data["age"]["inputs"]["export"]["observed_at"] == EDGE + offset
    assert data["matched"] == 379 and data["delivery"] == "not_run"


@pytest.mark.parametrize("side", ["baseline", "candidate"])
@pytest.mark.parametrize("maximum,code", [(60, 0), (59, 2)])
def test_earliest_revision_controls_expiry_in_either_order(grade, side, maximum, code):
    stamps = [NOW - 60, NOW] if side == "baseline" else [NOW, NOW - 60]
    status, data = grade(DAYS, 1, OBS, stamps[0], OBS, stamps[1], SKEW, maximum)
    assert status == code and data["measured_verdict"] == "pass"
    age = data["age"]
    assert age["expires_first"] == [side] and age["expires_at"] == NOW - 60 + 86401
    assert age["skew_seconds"] == 60 and age["status"] == ("skew_exceeded" if code else "current")
    assert data["candidate"]["verdict"] == "pass" and not data["regression"]


def test_zero_skew_permits_ties_and_first_stale_second_wins(grade):
    code, data = grade(OBS, EDGE, OBS, EDGE, SKEW, 0, DAYS, 1)
    assert code == 0 and data["age"]["expires_first"] == ["baseline", "candidate"]
    code, data = grade(OBS, EDGE - 1, OBS, NOW, SKEW, 0, DAYS, 1)
    assert code == 2 and data["age"]["status"] == "stale"
    assert data["age"]["skew_seconds"] == 86401


@pytest.mark.parametrize("pair", [True, False])
def test_expired_measurements_cannot_hide_a_broken_join(grade, pair):
    flags = [OBS, NOW] if pair else []
    code, data = grade(DAYS, 1, OBS, EDGE - 1, *flags, pair=pair, broken=True)
    assert code == 1 and data["measured_verdict"] == data["verdict"] == "fail"
    assert data["age"]["status"] == "stale"
    if pair:
        assert data["changes"]["newly_broken"][0]["line"] == 216 and data["regression"]


@pytest.mark.parametrize(
    "flags",
    [
        (DAYS, 1),
        (OBS, NOW),
        (DAYS, 1, OBS, NOW, OBS, NOW),
        (DAYS, 1, OBS, NOW, SKEW, 0),
        (DAYS, 1, OBS, NOW + 1),
        (DAYS, 0, OBS, NOW),
        (DAYS, 1, OBS, 0),
        (DAYS, 1, OBS, NOW, DAYS, 2),
        ("--export", "private-value"),
        ("--seed", 42, "--seed", 1337),
        ("--vendor", "checkpoint", "--vendor", "fortigate"),
        ("--scenario", "SCEN-004", "--scenario", "SCEN-005"),
    ],
)
def test_invalid_or_ambiguous_single_scope_cannot_open_evidence(grade, flags, monkeypatch):
    monkeypatch.setattr(
        scenario_check, "check", lambda *a, **kw: pytest.fail("unexpected evidence read")
    )
    status, data = grade(*flags, pair=False)
    assert status == 2 and "matched" not in data and "age" not in data


@pytest.mark.parametrize(
    "flags",
    [
        (
            OBS,
            NOW,
        ),
        (OBS, NOW, OBS, NOW, SKEW, -1),
        (OBS, NOW, OBS, NOW, SKEW, 1, SKEW, 2),
    ],
)
def test_invalid_pair_policy_withholds_changes(grade, flags):
    code, data = grade(DAYS, 1, *flags)
    assert code == 2 and "changes" not in data and "baseline" not in data


@pytest.mark.parametrize("duplicate", [True, False])
def test_rejected_preparation_writes_neither_directory(tmp_path, monkeypatch, capsys, duplicate):
    a, b = tmp_path / "one", tmp_path / "two"
    flags = ["--prepare", b] if duplicate else [DAYS, 1, OBS, NOW]
    code, data = invoke(monkeypatch, capsys, "--prepare", a, *flags)
    assert code == 2 and not a.exists() and not b.exists()


def test_undated_versions_still_use_the_original_shape(grade):
    for pair in (False, True):
        code, data = grade(pair=pair)
        assert code == 0 and "age" not in data and "measured_verdict" not in data
