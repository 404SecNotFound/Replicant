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
"""Exercise a different synthetic entity pool without lab data."""

import json

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.entities.model import EntityConfig, EntityModel
from replicant.resources import TECHNIQUE_CATALOG
from tests.test_rep001_pilot import NOW, make_pair
from tools.pilot_actions import action_plan
from tools.rep001_pilot import review
from tools.rep001_windows import plan_window


@pytest.mark.parametrize("change", ["missing", "extra", "count", "resolver", "parent", "type"])
def test_different_summary_cannot_earn_a_pass(tmp_path, change):
    pair = make_pair(tmp_path)
    path = pair / "negative.manifest.json"
    data = json.loads(path.read_bytes())
    entities = data["entities"]
    if change == "missing":
        del entities["internal_hosts"]
    elif change == "extra":
        entities["private-name"] = 1
    elif change == "count":
        entities["user_pool"] += 1
    elif change == "resolver":
        entities["resolver"] = "private-resolver"
    elif change == "parent":
        entities["parents"].append("private.invalid")
    else:
        entities["internal_hosts"] = float(entities["internal_hosts"])
    path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    assert result["positive"]["verdict"] == "pass"
    row = result["negative"]
    assert row["stage"] == "plan" and row["issues"] == ["entity_summary"]
    assert row["matched"] is None
    assert "private" not in json.dumps(row)
    [action] = action_plan(result)["actions"]
    assert action["code"] == "plan" and action["issues"] == ["entity_summary"]
    assert plan_window(pair, "negative", NOW)["status"] == "inconclusive"


def test_nondefault_plan_is_not_a_parser_failure(tmp_path):
    pair = make_pair(tmp_path)
    path = pair / "positive.manifest.json"
    data = json.loads(path.read_bytes())
    entities = EntityModel.build(EntityConfig(host_limit=32))
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(), entities=entities)
    plan = orch.build_plan(
        RunRequest(
            technique_id="REP-001",
            seed=1337,
            intensity="medium",
            duration="15m",
            controls="positive",
            anchor_epoch=data["anchor_epoch"],
            no_send=True,
        )
    )
    data["entities"] = entities.summary()
    path.write_text(json.dumps(data))
    export = pair / "positive.json"
    rows = json.loads(export.read_bytes())
    assert rows["events"][0]["src"] != plan.events[0].src
    fields = ("src", "dst", "dpt", "proto", "eventtime", "out_bytes")
    rows["events"] = [
        dict(run_id=data["run_id"], **{k: getattr(event, k) for k in fields})
        for event in plan.events
    ]
    rows["alerts"][0]["src"] = plan.events[0].src
    export.write_text(json.dumps(rows))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    assert result["positive"]["stage"] == "plan" and result["positive"]["matched"] is None
    assert "field_differences" not in result["positive"]


def test_order_of_summary_keys_does_not_change_the_verdict(tmp_path):
    pair = make_pair(tmp_path)
    path = pair / "positive.manifest.json"
    data = json.loads(path.read_bytes())
    data["entities"] = dict(reversed(data["entities"].items()))
    path.write_text(json.dumps(data))
    assert review(pair, NOW)["verdict"] == "pass"
    assert plan_window(pair, "positive", NOW)["status"] == "elapsed"
