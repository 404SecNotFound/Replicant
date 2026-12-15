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
"""Review two owner-supplied REP-001 exports locally. No SIEM connection or rule logic."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from replicant.config.settings import Settings
from replicant.core.models import RunManifest, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Control = Literal["positive", "negative"]


class Manifest(RunManifest):
    """Older manifests omit these fields. Never infer them from the filename."""

    controls: Control
    planned_control_counts: dict[str, int]
    emitted_control_counts: dict[str, int]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Revision(Record):
    lab: Name
    parser: Name
    parser_revision: Name
    rule_id: Name
    rule_revision: Name


class Scope(Record):
    owner: Name
    revision: Revision
    settle_seconds: int = Field(gt=0)
    clocks_checked: bool
    state_isolated: bool


class Pivot(Record):
    run_id: Name
    src: Name
    dst: Name
    dpt: int


class Event(Pivot):
    eventtime: int
    proto: int
    out_bytes: int


class Alert(Pivot):
    alert_id: Name
    rule_id: Name
    rule_revision: Name
    fired_at: int


class Export(Record):
    revision: Revision
    run_id: Name
    query_start: int
    observed_through: int
    complete: bool
    raw_count: int = Field(ge=0)
    events: list[Event]
    alerts: list[Alert]


def _epoch(value: str) -> int:
    stamp = datetime.fromisoformat(value)
    if stamp.utcoffset() is None:
        raise ValueError("missing time zone")
    return int(stamp.timestamp())


def _review(
    control: Control, manifest: Manifest, export: Export, scope: Scope, now: int
) -> dict[str, Any]:
    run = manifest.run_id
    stats = manifest.send_stats or {}
    count = manifest.event_count
    counts = {"positive": 0, "negative": 0, control: count}
    report: dict[str, Any] = {
        "run_id": run,
        "rendered": count,
        "received": export.raw_count,
        "parsed": len(export.events),
        "matched": None,
        "verdict": "inconclusive",
        "stage": "manifest",
    }
    if not (
        run.startswith("RUN-")
        and manifest.technique_id == "REP-001"
        and manifest.vendor == "fortigate"
        and manifest.intensity == "medium"
        and manifest.seed == 1337
        and manifest.duration == "15m"
        and manifest.controls == control
        and manifest.pace == "plan"
        and manifest.speed == 1
        and manifest.status == "done"
        and not manifest.partial
        and not manifest.error
        and manifest.marker_attestation.startswith("applied: ReplicantSynthetic")
        and manifest.planned_control_counts == manifest.emitted_control_counts == counts
        and stats.get("errors") == stats.get("oversize") == 0
        and stats.get("sends") == manifest.planned_event_count == count
        and manifest.ended_at
        and 0 < manifest.anchor_epoch <= now
        and abs(_epoch(manifest.started_at) - manifest.anchor_epoch) <= 5
    ):
        return report

    plan = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings()).build_plan(
        RunRequest(
            technique_id="REP-001",
            seed=1337,
            intensity="medium",
            duration="15m",
            controls=control,
            anchor_epoch=manifest.anchor_epoch,
            no_send=True,
        )
    )
    report.update(planned=len(plan.events), stage="plan")
    if len(plan.events) != count or count < 8 or plan.effective_params != manifest.params:
        return report
    expected = [
        Event.model_validate(
            dict(
                run_id=run,
                src=e.src,
                dst=e.dst,
                dpt=e.dpt,
                eventtime=e.eventtime,
                proto=e.proto,
                out_bytes=e.out_bytes,
            )
        )
        for e in plan.events
    ]
    first, last = expected[0].eventtime, expected[-1].eventtime
    ended = _epoch(manifest.ended_at)
    deadline = max(last, ended) + scope.settle_seconds
    report.update(
        stage="observation",
        started=_epoch(manifest.started_at),
        ended=ended,
        deadline=deadline,
        query_start=export.query_start,
        observed_through=export.observed_through,
    )
    if not (
        export.run_id == run
        and export.revision == scope.revision
        and export.complete
        and export.query_start <= first
        and last <= ended <= deadline <= export.observed_through <= now
    ):
        return report
    if export.raw_count != count:
        return dict(report, stage="receipt", verdict="fail")
    if Counter(export.events) != Counter(expected):
        missing = Counter(expected) - Counter(export.events)
        return dict(report, stage="mapping", verdict="fail", missing=sum(missing.values()))
    pivot = expected[0]
    seen: set[str] = set()
    for alert in export.alerts:
        if not (
            alert.run_id == run
            and alert.rule_id == scope.revision.rule_id
            and alert.rule_revision == scope.revision.rule_revision
            and (alert.src, alert.dst, alert.dpt) == (pivot.src, pivot.dst, pivot.dpt)
            and first <= alert.fired_at <= deadline
            and alert.alert_id not in seen
        ):
            return dict(report, stage="alert_identity")
        seen.add(alert.alert_id)
    if control == "positive" and export.alerts:
        latency = min(a.fired_at for a in export.alerts) - expected[7].eventtime
        if latency < 0:
            return dict(report, stage="alert_before_eighth_event")
        report["seconds_from_eighth_event"] = latency
    passed = bool(seen) == (control == "positive")
    return dict(
        report,
        stage="rule",
        matched=len(seen),
        alert_ids=sorted(seen),
        verdict="pass" if passed else "fail",
    )


def review(directory: Path, now: int) -> dict[str, Any]:
    """Check the normalized evidence in one private directory, without writing to it."""
    result: dict[str, Any] = {
        "scope": "Supplied records only. Lab provenance requires owner review.",
        "verdict": "inconclusive",
        "input_sha256": {},
    }

    def read(name: str) -> bytes:
        data = (directory / name).read_bytes()
        result["input_sha256"][name] = hashlib.sha256(data).hexdigest()
        return data

    try:
        scope = Scope.model_validate_json(read("scope.json"))
        result.update(revision=scope.revision.model_dump(), owner=scope.owner)
        if not scope.clocks_checked or not scope.state_isolated:
            return dict(result, stage="preconditions")
        positive = Manifest.model_validate_json(read("positive.manifest.json"), strict=True)
        negative = Manifest.model_validate_json(read("negative.manifest.json"), strict=True)
        first = Export.model_validate_json(read("positive.json"))
        second = Export.model_validate_json(read("negative.json"))
        if (
            positive.run_id == negative.run_id
            or positive.target != negative.target
            or positive.transport != negative.transport
            or positive.replicant_version != negative.replicant_version
            or first.observed_through >= negative.anchor_epoch
        ):
            return dict(result, stage="pair")
        result["positive"] = _review("positive", positive, first, scope, now)
        result["negative"] = _review("negative", negative, second, scope, now)
        if set(result["positive"].get("alert_ids", [])) & set(
            result["negative"].get("alert_ids", [])
        ):
            return dict(result, stage="reused_alert")
        states = {result[k]["verdict"] for k in ("positive", "negative")}
        result["verdict"] = (
            "fail" if "fail" in states else ("inconclusive" if "inconclusive" in states else "pass")
        )
    except (OSError, ValueError, OverflowError, ValidationError) as exc:
        # Avoid echoing raw lab data on schema errors.
        result.update(stage="inputs", error=type(exc).__name__)
        if isinstance(exc, ValidationError):
            result["field"] = list(exc.errors(include_input=False)[0]["loc"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    result = review(parser.parse_args().directory, int(time.time()))
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
