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
"""Each synthetic sample needs two current observations for a current pass."""

import json
import sys
import time

import pytest

from tools import rule_panel
from tools import specificity as sp

NOW = 1800000000
EDGE = NOW - 86400


@pytest.fixture(scope="module")
def paths(tmp_path_factory):
    root = tmp_path_factory.mktemp("private")
    pairs = []
    for seed in (1337, 1343):
        data, _ = sp.dataset(seed)
        export = sp.reference(data)
        paths = []
        for name in ("first", "second"):
            path = root / f"{seed}-{name}.json"
            path.write_text(export.model_copy(update={"rule_revision": name}).model_dump_json())
            paths.append(str(path))
        pairs.extend(["--pair", str(seed), *paths])
    return pairs


def stamp(seed=1337, first=EDGE, second=NOW):
    return ["--observed-at", str(seed), str(first), str(second)]


@pytest.fixture
def run(paths, monkeypatch, capsys):
    def invoke(*opts):
        monkeypatch.setattr(time, "time", lambda: NOW)
        monkeypatch.setattr(sys, "argv", ["panel", *paths, *opts])
        code = rule_panel.main()
        output = capsys.readouterr()
        assert not output.err and "private" not in output.out
        return code, json.loads(output.out)

    return invoke


def test_bind_by_seed_even_when_times_out_of_order_and_check_inclusive_boundary(run):
    code, report = run("--max-days", "1", *stamp(1343, NOW, NOW), *stamp())
    assert code == 0 and report["verdict"] == report["measured_verdict"] == "pass"
    assert report["age"] == dict(as_of=NOW, max_days=1, expires_at=NOW + 1, status="current")
    first, second = report["samples"]
    assert first["age"]["baseline"]["observed_at"] == EDGE
    assert second["age"]["baseline"]["expires_at"] == NOW + 86401
    assert first["age"]["candidate"]["status"] == "current"
    old = run()[1]
    assert "age" not in old and "measured_verdict" not in old
    assert old["totals"] == report["totals"]


@pytest.mark.parametrize("side", ["baseline", "candidate"])
def test_old_observation_on_one_side_prevents_a_current_pass(run, side):
    times = [EDGE, EDGE]
    times[int(side == "candidate")] -= 1
    code, report = run("--max-days", "1", *stamp(), *stamp(1343, *times))
    assert (
        code == 2 and report["verdict"] == "inconclusive" and report["measured_verdict"] == "pass"
    )
    assert report["age"]["status"] == "stale" and report["age"]["expires_at"] == NOW
    assert report["samples"][1]["age"][side]["status"] == "stale"
    assert report["samples"][1]["verdict"] == "inconclusive"
    assert report["samples"][1]["measured_verdict"] == "pass"
    assert report["samples"][0]["verdict"] == "pass"
    assert report["totals"]["positive_cases"] == 24


def test_staleness_cannot_hide_a_measured_failure(run):
    code, report = run(
        "--max-days", "1", *stamp(1337, NOW, EDGE - 1), *stamp(1343), "--max-false-alerts", "5"
    )
    assert code == 1 and report["measured_verdict"] == report["verdict"] == "fail"
    assert report["samples"][0]["verdict"] == "fail" and report["age"]["status"] == "stale"


@pytest.mark.parametrize(
    "args",
    [
        [],
        stamp(),
        stamp() + stamp(1344),
        stamp() + stamp("01337") + stamp(1343),
        stamp(1337, NOW + 1) + stamp(1343),
        stamp() + stamp(1343, NOW, 0),
        stamp(1337, -2) + stamp(1343),
        stamp() + stamp(1343, "invalid"),
        stamp() + stamp(1343) + ["--max-days", "3"],
        stamp() + stamp(1343, "9" * 100),
    ],
)
def test_ambiguous_or_invalid_policy_withholds_totals_before_opening_exports(
    run, args, monkeypatch
):
    monkeypatch.setattr(sp, "_read_export", lambda *_: pytest.fail("read export"))
    code, report = run("--max-days", "1", *args)
    assert code == 2 and report["verdict"] == "inconclusive"
    assert "totals" not in report and "samples" not in report


@pytest.mark.parametrize("extra", [[], ["--max-days", "0"], ["--max-days", "-1"]])
def test_times_need_an_explicit_positive_age_limit(run, extra):
    code, report = run(*stamp(), *stamp(1343), *extra)
    assert code == 2 and "totals" not in report
