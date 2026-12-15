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
"""Exercise recipe integrity through both the CLI and the offline coverage inventory."""

import json
import time
from pathlib import Path

import pytest

from replicant.cli.app import main
from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.replay import replay_evidence
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import snapshot

CATALOG = load_catalog(TECHNIQUE_CATALOG)


@pytest.fixture
def recipe(tmp_path: Path) -> Path:
    # REP-011 has no separate foil. "positive" reproduces "both" byte for byte.
    orch = Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path)))
    result = orch.validate(RunRequest(technique_id="REP-011", intensity="low", seed=7))
    return Path(result.evidence_path or "") / "replay.json"


@pytest.mark.parametrize(
    "field",
    ["effective_params", "duration", "param_overrides", "schema_version"],
)
def test_incomplete_recipe_cannot_receive_current_coverage(recipe, field):
    data = json.loads(recipe.read_bytes())
    del data[field]
    recipe.write_text(json.dumps(data))
    inventory = snapshot(recipe.parent.parent, "fortigate", int(time.time()), 30)
    assert inventory["invalid"] == [recipe.parent.name]
    assert not inventory["runs"]


@pytest.mark.parametrize(
    "update",
    [
        {"effective_params": None},
        {"param_overrides": []},
        {"seed": "7"},
        {"event_count": 2.5},
        {"controls": "positive"},
        {"replicant_version": "unrelated-build"},
        {"schema_version": "1.0"},
    ],
)
def test_reject_ambiguous_types_and_inconsistent_identity(recipe, update, capsys):
    data = json.loads(recipe.read_bytes())
    recipe.write_text(json.dumps({**data, **update}))
    assert main(["replay", str(recipe)]) == 3
    assert "PLAN PASS" not in capsys.readouterr().out


@pytest.mark.parametrize("key", ["seed", "countries", "renderer"])
def test_conflicting_values_are_never_silently_overwritten(recipe, key):
    token = f'"{key}":'
    raw = recipe.read_text()
    assert raw.count(token) == 1
    recipe.write_text(raw.replace(token, f"{token} null, {token}"))
    with pytest.raises(ValueError, match="duplicate"):
        replay_evidence(recipe, CATALOG, Settings())


def test_a_malformed_document_fails_before_plan_generation(recipe, monkeypatch):
    data = json.loads(recipe.read_bytes())
    data["schema_version"] = "unsupported"
    recipe.write_text(json.dumps(data))
    monkeypatch.setattr(Orchestrator, "build_plan", lambda *_: pytest.fail("built a plan"))
    with pytest.raises(ValueError, match="unsupported"):
        replay_evidence(recipe, CATALOG, Settings())


def test_an_unreadable_recipe_is_a_usage_error(recipe):
    recipe.write_text("null")
    assert main(["replay", str(recipe)]) == 3


def test_effective_parameters_retain_json_types(recipe):
    data = json.loads(recipe.read_text())
    data["effective_params"]["countries"] = float(data["effective_params"]["countries"])
    recipe.write_text(json.dumps(data))
    assert not replay_evidence(recipe, CATALOG, Settings()).parameters_match


def test_consistent_edits_to_both_parameter_maps_still_conflict_with_manifest(recipe):
    data = json.loads(recipe.read_text())
    for key in ("param_overrides", "effective_params"):
        data[key]["extra_setting"] = 1
    recipe.write_text(json.dumps(data))
    assert not replay_evidence(recipe, CATALOG, Settings()).parameters_match
