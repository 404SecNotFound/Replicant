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
"""Write bounded, portable evidence directories from observed validation runs."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import yaml

from replicant.core.models import EventRecord, RunManifest, RunRequest, Technique
from replicant.entities.model import EntityModel
from replicant.evidence.mapping import build_mapping
from replicant.profiles.base import VendorProfile
from replicant.validation import context
from replicant.validation.contract import ValidationContract
from replicant.validation.sources.file import parse_cef_line
from replicant.validation.verdict import ValidationResult

MAX_EVIDENCE_EVENTS = 10_000


def _canonical(event: EventRecord) -> bytes:
    line = json.dumps(event.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return (line + "\n").encode("utf-8")


def plan_bytes(events: list[EventRecord]) -> bytes:
    """Stable canonical bytes used to prove replay identity."""

    return b"".join(_canonical(event) for event in events)


def plan_digest(events: list[EventRecord]) -> str:
    digest = hashlib.sha256()
    for event in events:
        digest.update(_canonical(event))
    return digest.hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def component_digests(
    technique: Technique,
    contract: ValidationContract,
    profile: VendorProfile,
    entities: EntityModel,
    *,
    ingest: bool,
) -> dict[str, str]:
    """Identify relevant inputs even when two builds share the same release number."""

    from replicant.cef import serializer
    from replicant.scenario import engine
    from replicant.validation import evaluator, relationships
    from replicant.validation.sources import file as parser

    result: dict[str, str] = {}
    for name, model in (("technique", technique), ("contract", contract)):
        data = json.dumps(model.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        result[name] = hashlib.sha256(data.encode()).hexdigest()
    if context.contextual(technique.id):
        roles = context.inventory(technique.id, entities)
        result["synthetic_roles"] = hashlib.sha256(
            json.dumps(roles, sort_keys=True).encode()
        ).hexdigest()
        if context.__file__ and Path(context.__file__).is_file():
            result["role_checks"] = file_digest(Path(context.__file__))
    modules = [
        ("renderer", sys.modules[type(profile).__module__]),
        ("serializer", serializer),
        ("parser", parser),
        ("engine", engine),
        ("evaluator", evaluator),
        ("relationships", relationships),
    ]
    if ingest:
        from replicant.transport import syslog
        from replicant.validation import receipt, receiver

        modules.extend([("syslog", syslog), ("receiver", receiver), ("receipt", receipt)])
    for name, module in modules:
        if module.__file__ and Path(module.__file__).is_file():
            result[name] = file_digest(Path(module.__file__))
    return result


def sample_indices(total: int, limit: int = MAX_EVIDENCE_EVENTS) -> list[int]:
    if total <= limit:
        return list(range(total))
    first_count = limit // 3
    middle_count = limit // 3
    last_count = limit - first_count - middle_count
    middle_start = max(first_count, total // 2 - middle_count // 2)
    last_start = total - last_count
    return [
        *range(first_count),
        *range(middle_start, middle_start + middle_count),
        *range(last_start, total),
    ]


def _report(
    manifest: RunManifest,
    contract: ValidationContract,
    result: ValidationResult,
    sampled: int,
) -> str:
    original = result.observed_events
    if manifest.send_stats is None:
        opening = (
            "No collector was configured for this validation run. The evidence below records "
            "a locally rendered plan only and does not claim delivery or a detection alert."
        )
    else:
        opening = (
            f"The local receiver observed {original} run-tagged records. "
            f"{result.proves} {result.does_not_prove}"
        )
    diagnostics = "\n".join(
        f"- `{check.id}` · {check.status} · {check.observed}"
        for check in result.checks
        if check.id.startswith("ingest-")
        or check.id == "control-separated"
        or check.status == "fail"
    )
    truncation = (
        f"Telemetry is a bounded first/middle/last sample of {sampled} from {original} observed "
        f"records; {original - sampled} records are omitted."
        if sampled < original
        else f"Telemetry contains all {sampled} observed records."
    )
    return (
        "# Replicant validation evidence\n\n"
        f"{opening}\n\n"
        f"- Run: `{manifest.run_id}`\n"
        f"- Technique: `{contract.technique_id}` {contract.technique_name}\n"
        f"- Tier: `{result.tier}`\n"
        f"- Verdict: `{result.verdict.value}`\n"
        f"- Expected records: {result.expected_events}\n"
        f"- Observed records: {result.observed_events}\n\n"
        f"{truncation}\n\n"
        f"{diagnostics}\n"
    )


def write_evidence_pack(
    root: str | Path,
    *,
    manifest: RunManifest,
    contract: ValidationContract,
    result: ValidationResult,
    events: list[EventRecord],
    cef_lines: list[str],
    observed_links: list[dict[str, Any]] | None = None,
    request: RunRequest,
    technique: Technique,
    profile: VendorProfile,
    entities: EntityModel,
) -> ValidationResult:
    """Write the required evidence files and a downloadable ZIP archive."""

    evidence_root = Path(root)
    evidence_root.mkdir(parents=True, exist_ok=True)
    destination = evidence_root / manifest.run_id
    archive = evidence_root / f"{manifest.run_id}.zip"
    if destination.exists() or archive.exists():
        raise FileExistsError(f"evidence already exists for {manifest.run_id}")
    result = result.model_copy(
        update={"evidence_path": str(destination), "evidence_archive": str(archive)}
    )
    total = result.observed_events
    indices = sample_indices(total)
    if len(cef_lines) != len(indices):
        raise ValueError("telemetry sample length does not match the observed record count")
    if observed_links is not None:
        if len(observed_links) != len(indices):
            raise ValueError("missing observation links")
        sampled_events = [parse_cef_line(line) for line in cef_lines]
    else:
        sampled_events = [events[index].model_dump(mode="json") for index in indices]

    # Neither an incomplete ZIP nor a half-written directory is a retention candidate.
    with TemporaryDirectory(dir=evidence_root, prefix=".building-") as temporary:
        directory = Path(temporary) / manifest.run_id
        directory.mkdir()
        staged_zip = Path(temporary) / archive.name
        (directory / "manifest.json").write_text(
            json.dumps(manifest.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (directory / "contract.yaml").write_text(
            yaml.safe_dump(contract.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        (directory / "result.json").write_text(
            json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (directory / "telemetry.cef").write_text(
            "\n".join(cef_lines) + ("\n" if cef_lines else ""), encoding="utf-8"
        )
        telemetry_json: dict[str, Any] = {
            "original_count": total,
            "sample_count": len(sampled_events),
            "truncated": len(sampled_events) < total,
            "sample_strategy": "first-middle-last" if len(sampled_events) < total else "all",
            "source": "received_cef" if observed_links is not None else "plan",
            "events": sampled_events,
            "links": observed_links,
        }
        (directory / "telemetry.json").write_text(
            json.dumps(telemetry_json, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (directory / "mapping.md").write_text(build_mapping(technique, profile), encoding="utf-8")
        (directory / "REPORT.md").write_text(
            _report(manifest, contract, result, len(sampled_events)), encoding="utf-8"
        )
        replay = {
            "schema_version": "1.1",
            "component_sha256": component_digests(
                technique, contract, profile, entities, ingest=result.tier == "ingest"
            ),
            "artifact_sha256": {path.name: file_digest(path) for path in directory.iterdir()},
            "replicant_version": manifest.replicant_version,
            "technique_id": request.technique_id,
            "intensity": request.intensity,
            "seed": request.seed,
            "duration": request.duration,
            "controls": request.controls,
            "anchor_epoch": manifest.anchor_epoch,
            "param_overrides": request.param_overrides,
            "effective_params": manifest.params,
            "vendor": manifest.vendor,
            "event_count": len(events),
            "plan_sha256": plan_digest(events),
        }
        (directory / "replay.json").write_text(
            json.dumps(replay, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        with zipfile.ZipFile(staged_zip, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted(directory.iterdir()):
                bundle.write(path, arcname=f"{manifest.run_id}/{path.name}")
        directory.rename(destination)
        try:
            staged_zip.rename(archive)
        except OSError:
            destination.rename(directory)
            raise
    return result
