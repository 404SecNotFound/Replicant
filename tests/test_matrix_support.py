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
"""Find the same benign source line across three independent vendor exports."""

import json
import sys

import pytest

from replicant.config.settings import VENDORS
from tests.test_scenario_matrix import examples as examples
from tools import scenario_matrix

TRACE = "--trace-benign"


@pytest.fixture
def matrix(examples, tmp_path, monkeypatch, capsys):
    def invoke(
        changes, scenario="SCEN-005", *, reverse=False, trace=True, broken=None, stale=False
    ):
        flags = ["--scenario", scenario]
        if trace:
            flags.append(TRACE)
        if stale:
            flags.extend(["--max-days", "1"])
        for vendor in reversed(VENDORS) if reverse else VENDORS:
            root = examples / scenario / vendor
            paths = [root / "local.json"]
            for i, name in enumerate(("baseline", "unchanged")):
                data = json.loads((root / (name + ".json")).read_bytes())
                for j, lines in enumerate(changes.get(vendor, ([], []))[i]):
                    data["alerts"].append(
                        dict(
                            alert_id=f"private-{j}", fired_at=data["observed_through"], lines=lines
                        )
                    )
                if vendor == broken and i == 1:
                    data["complete"] = False
                path = tmp_path / (vendor + name)
                path.write_text(json.dumps(data))
                paths.append(path)
            flags.extend(["--profile", vendor, *map(str, paths)])
            if stale:
                flags.extend(["--observed-at", vendor, "1", "2", "3"])
        monkeypatch.setattr(sys, "argv", ["matrix", *flags])
        code = scenario_matrix.main()
        out = capsys.readouterr()
        assert not out.err and "private" not in out.out and "scorer exercise" not in out.out
        data = json.loads(out.out)
        assert data["detection"] == data["delivery"] == "not_run"
        return code, data

    return invoke


@pytest.mark.parametrize(
    "scenario,line,stage", [("SCEN-004", 10, "REP-054"), ("SCEN-005", 2, "REP-046")]
)
@pytest.mark.parametrize("reverse", [True, False])
def test_count_citations_once_per_alert_and_keep_profile_order(
    matrix, scenario, line, stage, reverse
):
    changes = {
        "paloalto": ([[line]], [[line], [line]]),
        "fortigate": ([], [[line]]),
        "checkpoint": ([[line]], []),
    }
    code, data = matrix(changes, scenario, reverse=reverse)
    assert code == 1 and data["failed_profiles"] == ["fortigate", "paloalto"]
    assert data["benign_support"] == [
        dict(
            line=line,
            stage=stage,
            kind="false_alerts",
            baseline={"paloalto": 1, "checkpoint": 1},
            candidate={"fortigate": 1, "paloalto": 2},
            increased_on=["fortigate", "paloalto"],
            decreased_on=["checkpoint"],
        )
    ]
    assert list(data["benign_support"][0]["candidate"]) == ["fortigate", "paloalto"]


@pytest.mark.parametrize(
    "scenario,line,second,positive", [("SCEN-004", 10, 86, 1), ("SCEN-005", 2, 217, 1)]
)
def test_mixed_support_stays_separate_from_benign_only_and_shared_comes_first(
    matrix, scenario, line, second, positive
):
    changes = {v: ([], [[second, positive]]) for v in VENDORS}
    changes["paloalto"] = ([], [[positive, second], [second, line]])
    code, data = matrix(changes, scenario)
    assert code == 1
    shared, one, two = data["benign_support"]
    assert shared["kind"] == "mixed" and shared["line"] == second
    assert shared["candidate"] == dict.fromkeys(VENDORS, 1)
    assert [r["line"] for r in (one, two)] == [line, second]
    assert all(
        r["kind"] == "false_alerts" and r["candidate"] == {"paloalto": 1} for r in (one, two)
    )
    assert data["profiles"]["paloalto"]["candidate"]["false_alerts"] == 1


def test_equal_totals_cannot_hide_a_new_record_and_a_resolved_record(matrix):
    code, data = matrix({"paloalto": ([[2], [3]], [[3], [4]])})
    assert code == 1
    persistent, new, resolved = data["benign_support"]
    assert [r["line"] for r in (persistent, new, resolved)] == [3, 4, 2]
    assert persistent["increased_on"] == persistent["decreased_on"] == []
    assert new["increased_on"] == resolved["decreased_on"] == ["paloalto"]
    assert not new["baseline"] and not resolved["candidate"]


@pytest.mark.parametrize("stale", [True, False])
def test_recovered_citations_do_not_block_a_clean_candidate(matrix, stale):
    code, data = matrix({"fortigate": ([[2]], [])}, stale=stale)
    assert code == (2 if stale else 0)
    assert data["benign_support"][0]["decreased_on"] == ["fortigate"]
    assert data["failed_profiles"] == []


@pytest.mark.parametrize("vendor", VENDORS)
def test_incomplete_input_never_releases_a_partial_trace(matrix, vendor):
    code, data = matrix({"fortigate": ([], [[2]])}, broken=vendor)
    assert code == 2 and "profiles" not in data and "benign_support" not in data


def test_trace_adds_only_the_requested_field(matrix):
    plain, report = matrix({}, trace=False)
    code, traced = matrix({})
    assert plain == code == 0 and traced.pop("benign_support") == []
    assert traced == report
