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
"""Deterministic plan replay from an evidence pack."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from replicant import __version__
from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, Intensity, RunManifest, RunRequest
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import component_digests, file_digest, plan_digest
from replicant.scenario.engine import ScenarioPlan


class _Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["1.0", "1.1"] = "1.0"
    replicant_version: str
    technique_id: str
    intensity: Intensity
    seed: int
    controls: Literal["both", "positive", "negative"]
    anchor_epoch: int
    vendor: str
    event_count: int = Field(ge=0)
    plan_sha256: str
    duration: str | None = None
    param_overrides: dict[str, Any] = Field(default_factory=dict)
    effective_params: dict[str, Any] | None = None
    artifact_sha256: dict[str, str] | None = None
    component_sha256: dict[str, str] | None = None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate key in replay evidence")
    return fields


def _metadata(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("excessive nesting in replay evidence") from exc
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object in replay evidence")
    return data


def read_recipe(path: Path) -> _Recipe:
    """Validate the entire recipe before selecting a profile or generating a plan."""
    data = _metadata(path)
    if data.get("schema_version", "1.0") not in ("1.0", "1.1"):
        raise ValueError("unsupported replay recipe version")
    try:
        recipe = _Recipe.model_validate(data)
    except ValidationError as exc:
        raise ValueError("invalid replay recipe fields") from exc
    if recipe.vendor not in VENDORS:
        raise ValueError("unknown replay vendor")
    if recipe.schema_version == "1.1":
        if recipe.artifact_sha256 is None or recipe.component_sha256 is None:
            raise ValueError("recipe 1.1 requires artifact and component digests")
        if recipe.effective_params is None or not {"duration", "param_overrides"} <= data.keys():
            raise ValueError("recipe 1.1 requires duration, overrides and effective parameters")
    elif "artifact_sha256" in data or "component_sha256" in data:
        raise ValueError("recipe digests require schema version 1.1")
    return recipe


def _check_identity(recipe: _Recipe, path: Path) -> RunManifest:
    """Equal plan hashes can conceal a different control selection or run request."""
    data = _metadata(path)
    try:
        manifest = RunManifest.model_validate(data, strict=True)
    except ValidationError as exc:
        raise ValueError("invalid replay manifest fields") from exc
    for field in (
        "technique_id",
        "vendor",
        "intensity",
        "seed",
        "controls",
        "duration",
        "anchor_epoch",
        "replicant_version",
        "event_count",
    ):
        if getattr(recipe, field) != getattr(manifest, field):
            raise ValueError(f"replay recipe disagrees with manifest on {field}")
    return manifest


class ReplayResult(BaseModel):
    matches: bool
    artifacts_match: bool | None = None
    changed_artifacts: list[str]
    changed_components: list[str] | None = None
    parameters_match: bool
    technique_id: str
    expected_events: int
    observed_events: int
    expected_sha256: str
    observed_sha256: str
    warning: str | None = None


def replay_evidence(path: str | Path, catalog: Catalog, settings: Settings) -> ReplayResult:
    return replay_with_plan(path, catalog, settings)[0]


def replay_with_plan(
    path: str | Path, catalog: Catalog, settings: Settings
) -> tuple[ReplayResult, ScenarioPlan]:
    """Return the rebuilt plan alongside its checks without serializing the events."""
    supplied = Path(path)
    replay_path = supplied / "replay.json" if supplied.is_dir() else supplied
    recipe = read_recipe(replay_path)
    replay_settings = settings.model_copy(update={"vendor": recipe.vendor})
    request = RunRequest(
        technique_id=recipe.technique_id,
        intensity=recipe.intensity,
        seed=recipe.seed,
        duration=recipe.duration,
        no_send=True,
        controls=recipe.controls,
        anchor_epoch=recipe.anchor_epoch,
        param_overrides=recipe.param_overrides,
        pace="burst",
    )
    hashes = recipe.artifact_sha256
    components = recipe.component_sha256
    manifest = None
    ingest = False
    changed: list[str] = []
    if hashes is not None:
        required = {
            "manifest.json",
            "contract.yaml",
            "result.json",
            "telemetry.cef",
            "telemetry.json",
            "mapping.md",
            "REPORT.md",
        }
        for name in sorted(required):
            artifact = replay_path.parent / name
            if (
                artifact.is_symlink()
                or not artifact.is_file()
                or file_digest(artifact) != hashes.get(name)
            ):
                changed.append(name)
        if "manifest.json" not in changed:
            manifest = _check_identity(recipe, replay_path.parent / "manifest.json")
            ingest = manifest.send_stats is not None
        if "result.json" not in changed:
            # Select the measurement from intact artifacts, never from the
            # digest keys themselves. Older ingest recipes lack all three.
            data = _metadata(replay_path.parent / "result.json")
            if data.get("tier") not in ("plan", "ingest"):
                raise ValueError("invalid replay result tier")
            if manifest is not None and ingest != (data["tier"] == "ingest"):
                raise ValueError("replay result tier disagrees with manifest")
            ingest = data["tier"] == "ingest"

    orchestrator = Orchestrator(catalog, replay_settings)
    plan = orchestrator.build_plan(request)
    observed_hash = plan_digest(plan.events)
    expected_hash = recipe.plan_sha256
    expected_count = recipe.event_count
    # Python considers True, 1 and 1.0 equal. Preserve the types in the evidence.
    expected_params = json.dumps(recipe.effective_params, sort_keys=True)
    parameters_match = recipe.effective_params is None or (
        json.dumps(plan.effective_params, sort_keys=True) == expected_params
        and (manifest is None or json.dumps(manifest.params, sort_keys=True) == expected_params)
    )
    recorded_version = recipe.replicant_version
    warning = None
    if recorded_version != __version__:
        warning = (
            f"evidence was generated by Replicant {recorded_version}; replay used {__version__}"
        )
    changed_components: list[str] | None = None
    if components is not None:
        current = component_digests(
            catalog.by_id(request.technique_id),
            orchestrator.validation_contract(request.technique_id),
            orchestrator.profile,
            orchestrator.entities,
            ingest=ingest,
        )
        changed_components = sorted(
            key
            for key in current.keys() | components.keys()
            if current.get(key) != components.get(key)
        )

    result = ReplayResult(
        artifacts_match=not changed if hashes is not None else None,
        changed_artifacts=changed,
        changed_components=changed_components,
        matches=(
            observed_hash == expected_hash
            and len(plan.events) == expected_count
            and parameters_match
        ),
        parameters_match=parameters_match,
        technique_id=request.technique_id,
        expected_events=expected_count,
        observed_events=len(plan.events),
        expected_sha256=expected_hash,
        observed_sha256=observed_hash,
        warning=warning,
    )
    return result, plan
