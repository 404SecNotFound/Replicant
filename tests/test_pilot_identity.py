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
"""Keep pilot run identifiers compatible with the Coverage board."""

import json
from datetime import UTC, datetime

import pytest

from replicant.audit.manifest import new_run_id
from tests.test_rep001_pilot import NOW, make_pair
from tools.pilot_actions import action_plan
from tools.rep001_pilot import review
from tools.rep001_windows import plan_window


def relabel(pair, control, identity):
    # A consistent label across all sources is insufficient if it cannot be a run ID.
    manifest = pair / f"{control}.manifest.json"
    export = pair / f"{control}.json"
    previous = json.loads(manifest.read_bytes())["run_id"]
    for path in (manifest, export):
        path.write_text(path.read_text().replace(previous, identity))


@pytest.mark.parametrize(
    "identity",
    [
        "RUN-",
        "RUN-private-value",
        "RUN-20250616T010101Z-12345",
        "RUN-20250616T010101Z-1234567",
        "RUN-20250616T010101Z-ABCDEF",
        "RUN-２０２５０６１６T010101Z-abcdef",
        "RUN-20250229T010101Z-abcdef",
        "RUN-20250616T246000Z-abcdef",
    ],
)
def test_consistent_but_invalid_identity_cannot_score(tmp_path, identity):
    pair = make_pair(tmp_path)
    relabel(pair, "positive", identity)
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    assert result["file"] == "positive.manifest.json" and result["field"] == ["run_id"]
    assert identity not in json.dumps(result)
    assert action_plan(result)["actions"][0]["code"] == "inputs"
    assert plan_window(pair, "positive", NOW)["status"] == "inconclusive"


@pytest.mark.parametrize("blank", ["", "   "])
def test_two_unknown_generator_versions_are_not_a_match(tmp_path, blank):
    pair = make_pair(tmp_path)
    for side in ("positive", "negative"):
        path = pair / f"{side}.manifest.json"
        path.write_text(json.dumps(dict(json.loads(path.read_bytes()), replicant_version=blank)))
        assert plan_window(pair, side, NOW)["status"] == "inconclusive"
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive" and result["field"] == ["replicant_version"]


def test_real_generator_identity_survives_a_leap_day(tmp_path):
    pair = make_pair(tmp_path)
    relabel(pair, "negative", new_run_id(datetime(2024, 2, 29, 23, 59, 59, tzinfo=UTC)))
    assert review(pair, NOW)["verdict"] == "pass"
    assert plan_window(pair, "negative", NOW)["status"] == "elapsed"
