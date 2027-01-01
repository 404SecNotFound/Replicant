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
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from replicant.config.settings import Settings
from replicant.core.models import CollectorProfile, RunManifest, RunRequest, load_catalog
from replicant.core.orchestrator import SYNTHETIC_MARKER_LABEL, Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.transport.syslog import HeaderTimezone, SyslogFormat
from tools.event_diff import mapping_diff
from tools.evidence_json import load_evidence
from tools.pilot_actions import action_plan
from tools.review_inputs import Once, export_age

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Control = Literal["positive", "negative"]


class Manifest(RunManifest):
    """Older manifests omit these fields. Never infer them from the filename."""

    run_id: str = Field(pattern=r"^RUN-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
    replicant_version: str = Field(pattern=r"\S")
    controls: Control
    planned_control_counts: dict[str, int]
    emitted_control_counts: dict[str, int]

    @field_validator("run_id")
    @classmethod
    def _valid_stamp(cls, value: str) -> str:
        # The generator embeds a UTC timestamp. Keep observation times independent.
        datetime.fromisoformat(value.split("-")[1])
        return value


def _manifest_issues(manifest: Manifest) -> list[str]:
    """Check the terminal send record without relying on legacy loader defaults."""
    issues = []
    if not (
        {"status", "partial", "error", "speed"} <= manifest.model_fields_set
        and manifest.status == "done"
        and not manifest.partial
        and manifest.error is None
        and manifest.updated_at == manifest.ended_at
        and manifest.rate is not None
        and manifest.rate > 0
    ):
        issues.append("final_state")

    # CollectorProfile.endpoint() writes host:port/transport, including IPv6 hosts.
    address, _, transport = manifest.target.rpartition("/")
    host, _, port = address.rpartition(":")
    try:
        endpoint = CollectorProfile.model_validate(dict(host=host, port=port, transport=transport))
    except ValidationError:
        issues.append("collector_endpoint")
    else:
        if endpoint.endpoint() != manifest.target or transport != manifest.transport:
            issues.append("collector_endpoint")
    marker = f"applied: {SYNTHETIC_MARKER_LABEL}"
    if manifest.marker_attestation not in (
        f"{marker} (forced by --mark-synthetic)",
        f"{marker} (default for non-loopback send to {host})",
    ):
        issues.append("marker_attestation")

    stats = manifest.send_stats or {}
    if not (
        stats.get("sends") == manifest.planned_event_count == manifest.event_count
        and stats.get("bytes", 0) >= manifest.event_count > 0
        and all(stats.get(k) == 0 for k in ("errors", "oversize", "reconnects", "resent"))
    ):
        issues.append("send_stats")
    return issues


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


class PreparedRun(NamedTuple):
    report: dict[str, Any]
    expected: list[Event]
    ended: int
    deadline: int


def prepare_run(
    control: Control, manifest: Manifest, scope: Scope, now: int
) -> PreparedRun | dict[str, Any]:
    """Rebuild the expected timeline or return the failed manifest/plan check."""
    run = manifest.run_id
    count = manifest.event_count
    counts = {"positive": 0, "negative": 0, control: count}
    report: dict[str, Any] = {
        "run_id": run,
        "rendered": count,
        "matched": None,
        "verdict": "inconclusive",
        "stage": "manifest",
    }
    issues = _manifest_issues(manifest)
    if issues:
        return dict(report, issues=issues)
    if not (
        manifest.technique_id == "REP-001"
        and manifest.vendor == "fortigate"
        and manifest.intensity == "medium"
        and manifest.seed == 1337
        and manifest.duration == "15m"
        and manifest.controls == control
        and manifest.pace == "plan"
        and manifest.speed == 1
        and manifest.transport in ("udp", "tcp", "tls")
        and manifest.planned_control_counts == manifest.emitted_control_counts == counts
        and manifest.ended_at
        and 0 < manifest.anchor_epoch <= now
        and abs(_epoch(manifest.started_at) - manifest.anchor_epoch) <= 5
    ):
        return report

    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings())
    # Compare JSON types too. Python treats 254 and 254.0 as equal.
    if json.dumps(manifest.entities, sort_keys=True) != json.dumps(
        orch.entities.summary(), sort_keys=True
    ):
        return dict(report, stage="plan", issues=["entity_summary"])
    plan = orch.build_plan(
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
    ended = _epoch(manifest.ended_at)
    deadline = max(expected[-1].eventtime, ended) + scope.settle_seconds
    return PreparedRun(report, expected, ended, deadline)


def _review(
    control: Control, manifest: Manifest, export: Export, scope: Scope, now: int
) -> dict[str, Any]:
    prepared = prepare_run(control, manifest, scope, now)
    received = dict(received=export.raw_count, parsed=len(export.events))
    if isinstance(prepared, dict):
        return dict(prepared, **received)
    report, expected, ended, deadline = prepared
    report.update(received)
    run, count = manifest.run_id, manifest.event_count
    first, last = expected[0].eventtime, expected[-1].eventtime
    report.update(
        stage="observation",
        started=_epoch(manifest.started_at),
        ended=ended,
        deadline=deadline,
        query_start=export.query_start,
        observed_through=export.observed_through,
    )
    issues = []
    if export.run_id != run:
        issues.append("run_mismatch")
    if export.revision != scope.revision:
        issues.append("revision_mismatch")
    if not export.complete:
        issues.append("incomplete_export")
    if export.query_start > first:
        issues.append("late_query_start")
    if ended < last:
        issues.append("early_run_end")
    if export.observed_through < deadline:
        issues.append("short_window")
        report["shortfall_seconds"] = deadline - export.observed_through
    if export.observed_through > now:
        issues.append("future_observation")
    if issues:
        return dict(report, issues=issues)
    if export.raw_count != count:
        return dict(report, stage="receipt", verdict="fail", receipt_delta=export.raw_count - count)
    difference = mapping_diff(expected, export.events, Event.model_fields)
    if difference["missing"] or difference["unexpected"]:
        return dict(report, stage="mapping", verdict="fail", **difference)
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


def _pair_issues(positive: Manifest, negative: Manifest, observed_through: int) -> list[str]:
    """Require comparable delivery settings and disjoint collection periods."""
    issues = []
    if positive.run_id == negative.run_id:
        issues.append("duplicate_run")
    if positive.target != negative.target or positive.transport != negative.transport:
        issues.append("collector_mismatch")
    if positive.replicant_version != negative.replicant_version:
        issues.append("version_mismatch")
    if positive.syslog_format != negative.syslog_format or positive.syslog_format not in get_args(
        SyslogFormat
    ):
        issues.append("syslog_format")
    if (
        positive.syslog_timezone != negative.syslog_timezone
        or positive.syslog_timezone not in get_args(HeaderTimezone)
    ):
        issues.append("syslog_timezone")
    # The manifest start may precede its event anchor by up to five seconds.
    if observed_through >= min(negative.anchor_epoch, _epoch(negative.started_at)):
        issues.append("overlapping_runs")
    return issues


def _check_scope(recorded: Scope, original: Path, current: Path) -> tuple[str | None, list[str]]:
    """Compare only known fields and never return supplied values in a diagnostic."""
    try:
        if current.samefile(original):
            return None, ["same_file"]
        raw = current.read_bytes()
        approved = Scope.model_validate(load_evidence(raw))
    except (OSError, ValueError):
        return None, ["invalid_current_scope"]
    issues = [
        key
        for key in Scope.model_fields
        if key != "revision" and getattr(recorded, key) != getattr(approved, key)
    ]
    issues.extend(
        f"revision.{key}"
        for key in Revision.model_fields
        if getattr(recorded.revision, key) != getattr(approved.revision, key)
    )
    return hashlib.sha256(raw).hexdigest(), issues


def review(directory: Path, now: int, *, current_scope: Path | None = None) -> dict[str, Any]:
    """Check the normalized evidence in one private directory, without writing to it."""
    result: dict[str, Any] = {
        "scope": "Supplied records only. Lab provenance requires owner review.",
        "verdict": "inconclusive",
        "input_sha256": {},
    }

    reading: str | None = None

    def read(name: str) -> dict[str, Any]:
        nonlocal reading
        reading = name
        data = (directory / name).read_bytes()
        result["input_sha256"][name] = hashlib.sha256(data).hexdigest()
        return load_evidence(data)

    try:
        scope = Scope.model_validate(read("scope.json"))
        if current_scope is not None:
            digest, differences = _check_scope(scope, directory / "scope.json", current_scope)
            if digest is not None:
                result["current_scope_sha256"] = digest
            if differences:
                return dict(result, stage="current_scope", issues=differences)
        result.update(revision=scope.revision.model_dump(), owner=scope.owner)
        if not scope.clocks_checked or not scope.state_isolated:
            return dict(result, stage="preconditions")
        positive = Manifest.model_validate(read("positive.manifest.json"), strict=True)
        negative = Manifest.model_validate(read("negative.manifest.json"), strict=True)
        first = Export.model_validate(read("positive.json"))
        second = Export.model_validate(read("negative.json"))
        reading = None
        issues = _pair_issues(positive, negative, first.observed_through)
        if issues:
            return dict(result, stage="pair", issues=issues)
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
        if reading is not None:
            result["file"] = reading
        if isinstance(exc, ValidationError):
            # Locations can contain untrusted extra keys even with include_input=False.
            known = {
                k
                for model in (Manifest, Scope, Revision, Export, Event, Alert)
                for k in model.model_fields
            }
            result["field"] = [
                part if isinstance(part, int) or part in known else "<unknown>"
                for part in exc.errors(include_input=False)[0]["loc"]
            ]
    return result


def _limited_review(args: argparse.Namespace, now: int) -> dict[str, Any]:
    days = args.max_days
    through = args.valid_through
    limits = {
        "delay_seconds": args.max_delay_seconds,
        "positive_repeats": args.max_positive_repeats,
    }
    if (
        getattr(args, "repeated", False)
        or (days is not None and days < 1)
        or (through is not None and (days is None or through < now))
        or any(value is not None and value < 0 for value in limits.values())
    ):
        return dict(verdict="inconclusive", stage="limits")

    result = review(args.directory, now, current_scope=args.current_scope)
    if days is None and all(value is None for value in limits.values()):
        return result

    # A single good control or a reused alert cannot establish a paired measurement.
    measured = result["verdict"]
    positive, negative = result.get("positive", {}), result.get("negative", {})
    complete = (
        measured != "inconclusive" and positive.get("stage") == negative.get("stage") == "rule"
    )
    ended = min(positive["ended"], negative["ended"]) if complete else None
    matched = positive["matched"] if complete else None
    observations = {
        "delay_seconds": positive.get("seconds_from_eighth_event") if matched else None,
        "positive_repeats": matched - 1 if matched else None,
    }

    checks: dict[str, Any] = {}
    verdict = measured
    if days is not None:
        age = export_age(ended, now, days)
        checks["age"] = dict(age, max_days=days)
        if through is not None:
            expiry = age["expires_at"]
            short = None if expiry is None else max(0, through - expiry + 1)
            checks["sign_off"] = dict(
                valid_through=through,
                short_by_seconds=short,
                covered=None if short is None else short == 0,
            )
        if age["status"] != "current" and measured == "pass":
            verdict = "inconclusive"
    for name, maximum in limits.items():
        if maximum is None:
            continue
        observed = observations[name]
        passed = observed <= maximum if observed is not None else None
        checks[name] = dict(maximum=maximum, observed=observed, passed=passed)
        if verdict == "pass" and passed is not True:
            verdict = "fail" if passed is False else "inconclusive"
    # A future shortfall cannot erase a failure measured on a current pair.
    if through is not None and verdict == "pass" and not checks["sign_off"]["covered"]:
        verdict = "inconclusive"
    return dict(result, measured_verdict=measured, verdict=verdict, checks=checks, as_of=now)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--current-scope",
        type=Path,
        action=Once,
        help="Require a separate current scope matching the recorded scope before scoring",
    )
    parser.add_argument(
        "--max-days", type=int, action=Once, help="Maximum age in days from the earlier run end"
    )
    parser.add_argument(
        "--valid-through",
        type=int,
        action=Once,
        metavar="EPOCH",
        help="Require paired evidence to remain current through this Unix second with --max-days",
    )
    parser.add_argument(
        "--max-delay-seconds",
        type=int,
        action=Once,
        help="Maximum seconds from the eighth positive event to the first matching alert",
    )
    parser.add_argument(
        "--max-positive-repeats",
        type=int,
        action=Once,
        help="Maximum additional matching positive alerts",
    )
    parser.add_argument(
        "--actions-only",
        action="store_true",
        help="Print verdicts and prioritized remediation steps without evidence identifiers",
    )
    args = parser.parse_args()
    result = _limited_review(args, int(time.time()))
    if args.actions_only:
        result = action_plan(result)
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
