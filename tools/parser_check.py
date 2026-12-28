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
"""Check normalized CEF values against a complete offline plan. No collector or rule."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.config.settings import Settings
from replicant.core.models import EventRecord, RunManifest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import MAX_EVIDENCE_EVENTS, plan_digest, sample_indices
from replicant.evidence.replay import read_recipe, replay_with_plan
from replicant.profiles.base import VendorProfile
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from replicant.validation.verdict import ValidationResult, Verdict
from tools import count_windows, dns_review, session_review
from tools.evidence_json import load_evidence
from tools.parser_faults import Faults, compare_faults
from tools.plan_evidence import verify_plan
from tools.review_inputs import Once, export_age

# Each reference currently covers one logical family. Compare only its documented pivots.
_NETWORK = ("src", "dst", "dpt", "proto", "eventtime")
FIELDS = {
    "REP-001": (*_NETWORK, "out_bytes"),
    "REP-011": ("src", "eventtime", "duser", "reason", "tunnelip", "srccountry"),
    "REP-016": (*_NETWORK, "qname", "rcode"),
    "REP-020": (*_NETWORK, "qname"),
}
_LOGICAL = {
    "action": "act",
    "eventtime": "rt",
    "session_id": "externalId",
    "out_bytes": "out",
    **{k: f"FTNTFGT{k}" for k in ("reason", "tunnelip", "srccountry", "qname", "rcode")},
}
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class PlanSample(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    source: Literal["plan"]
    original_count: int
    sample_count: int
    sample_strategy: Literal["all", "first-middle-last"]
    truncated: bool
    links: None
    events: list[EventRecord]


class Row(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    line: int = Field(gt=0)
    fields: dict[str, int | str | None]


class Export(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    parser: Name
    parser_revision: Name
    telemetry_sha256: str
    complete: bool
    events: list[Row]


class Inconclusive(ValueError):
    """Only fixed messages from this class may be displayed on input errors."""


def _normalize(name: str, value: str | None, vendor: str) -> int | str | None:
    if value is None or not value.strip():
        return None
    if name == "proto" and vendor == "paloalto":
        return {"tcp": 6, "udp": 17}.get(value, value)
    if (
        name in {"eventtime", "spt", "dpt", "out_bytes", "proto"}
        and value.isascii()
        and value.isdigit()
    ):
        number = int(value)
        if name == "eventtime" and vendor == "checkpoint":
            # Synthetic plans have whole seconds. Never round away unexpected milliseconds.
            return number // 1000 if number % 1000 == 0 else value
        return number
    return value


def _local(
    lines: Iterable[str],
    profile: VendorProfile,
    vendor: str,
    events: list[EventRecord],
    keys: tuple[str, ...],
) -> list[Row]:
    mappings: dict[tuple[str, str], dict[str, str | None]] = {}
    actions = {}
    if "action" in keys:
        for action in ("accept", "deny"):
            native_action = profile.detection_metadata("traffic", "forward", "", action).action
            if not native_action or native_action in actions:
                raise Inconclusive("ambiguous traffic action mapping")
            actions[native_action] = action
    rows = []
    for number, line in enumerate(lines, 1):
        event = events[number - 1]
        family = (event.log_type, event.subtype)
        if family not in mappings:
            # spt is a standard CEF tuple field outside the catalog signal vocabulary.
            mappings[family] = {
                field: (
                    "spt"
                    if field == "spt"
                    else profile.detection_field_name(
                        _LOGICAL.get(field, field), log_type=event.log_type, subtype=event.subtype
                    )
                )
                for field in keys
            }
        native = mappings[family]
        record = parse_cef_line(line)
        fields = {}
        for field, key in native.items():
            value = record.get(key) if key else None
            if key == "cs4" and record.get("cs4Label") != "Source Region":
                value = None
            if key == "cn1" and record.get("cn1Label") != "SessionID":
                value = None
            if field == "action" and value and value.strip():
                value = actions.get(value, "unknown")
            fields[field] = _normalize(field, value, vendor)
        rows.append(Row(line=number, fields=fields))
    return rows


def _full_input(
    path: Path,
    orchestrator: Orchestrator,
    events: list[EventRecord],
    indices: list[int],
    sample_sha256: str,
    local_keys: tuple[str, ...] | None,
) -> tuple[str, list[Row]]:
    """Verify one bounded line at a time, including positions absent from the pack."""
    selected = set(indices)
    full = hashlib.sha256()
    sample = hashlib.sha256()

    def verified_lines() -> Iterator[str]:
        with path.open("rb") as stream:
            for index, event in enumerate(events):
                expected = (orchestrator.render_line(event) + "\n").encode("utf-8")
                raw = stream.readline(len(expected) + 1)
                if raw != expected:
                    raise Inconclusive("full CEF input disagrees with replay")
                full.update(raw)
                if index in selected:
                    sample.update(raw)
                yield raw[:-1].decode("utf-8")
            if stream.read(1):
                raise Inconclusive("extra data after full CEF input")
        if sample.hexdigest() != sample_sha256:
            raise Inconclusive("archived CEF sample disagrees with full input")

    rows: list[Row] = []
    if local_keys is None:
        # An export still needs every source byte verified before comparing its digest.
        for _ in verified_lines():
            pass
    else:
        rows = _local(
            verified_lines(),
            orchestrator.profile,
            orchestrator.settings.vendor,
            events,
            local_keys,
        )
    return full.hexdigest(), rows


def _compare(
    events: list[EventRecord],
    rows: list[Row],
    keys: tuple[str, ...],
    faults: Faults | None = None,
    *,
    sessions: bool = False,
) -> dict[str, Any]:
    by_line: dict[int, list[Row]] = defaultdict(list)
    known = set(keys)
    if sessions:
        known.add("session_id")
    for row in rows:
        if row.line > len(events) or row.fields.keys() - known:
            raise Inconclusive("unknown source line or field in parser export")
        by_line[row.line].append(row)
    missing: list[int] = []
    duplicates: list[int] = []
    fields = {key: {"missing": 0, "changed": 0} for key in keys}
    matched = 0
    for line, event in enumerate(events, 1):
        group = by_line[line]
        if len(group) != 1:
            (duplicates if group else missing).append(line)
            if faults is not None:
                faults[line, "row"] = "duplicate" if group else "missing"
            continue
        clean = True
        for key in keys:
            expected = getattr(event, key, event.extra.get(key))
            if expected is None:
                raise Inconclusive("incomplete expected fields in plan")
            actual = group[0].fields.get(key)
            if actual == expected:
                continue
            clean = False
            absent = actual is None or (isinstance(actual, str) and not actual.strip())
            status = "missing" if absent else "changed"
            fields[key][status] += 1
            if faults is not None:
                faults[line, key] = status
            fields[key].setdefault("first_line", line)
        matched += int(clean)
    result: dict[str, Any] = dict(
        verdict="pass" if matched == len(events) else "fail",
        expected=len(events),
        observed=len(rows),
        matched=matched,
        missing_lines=missing,
        duplicate_lines=duplicates,
        fields=fields,
    )
    if sessions:
        result.update(
            network_verdict=result["verdict"],
            native_session_id="not_established",
            delivery="not_run",
        )
        if result["network_verdict"] == "pass":
            result["session_review"] = session_review.evaluate(events, rows)
            result["verdict"] = result["session_review"]["verdict"]
    return result


def _read_export(path: Path, digest: str) -> tuple[Export, str]:
    data = path.read_bytes()
    parsed = Export.model_validate(load_evidence(data))
    if not parsed.complete or parsed.telemetry_sha256 != digest:
        raise Inconclusive("incomplete export or different CEF input")
    return parsed, hashlib.sha256(data).hexdigest()


def _age(
    manifest: RunManifest,
    days: int,
    observations: dict[str, int],
    now: int,
) -> dict[str, Any]:
    """Date the verified manifest and parser observations independently of CEF time."""
    if not manifest.ended_at:
        raise Inconclusive("missing plan completion time")
    started = datetime.fromisoformat(manifest.started_at)
    ended = datetime.fromisoformat(manifest.ended_at)
    if started.utcoffset() is None or ended.utcoffset() is None or started > ended:
        raise Inconclusive("check the plan clock and timezone")
    stamps = {"plan": int(ended.timestamp()), **observations}
    if not all(type(stamp) is int and 0 < stamp <= now for stamp in stamps.values()):
        raise Inconclusive("check the maximum age and observation times")
    inputs = {name: export_age(stamp, now, days) for name, stamp in stamps.items()}
    first = min(stamps.values())
    limiting = [name for name, stamp in stamps.items() if stamp == first]
    earliest = inputs[limiting[0]]
    return dict(
        inputs=inputs,
        as_of=now,
        max_days=days,
        status=earliest["status"],
        expires_at=earliest["expires_at"],
        expires_first=limiting,
    )


def _dated(report: dict[str, Any], age: dict[str, Any] | None) -> dict[str, Any]:
    if age is not None:
        report.update(age=age, measured_verdict=report["verdict"])
        if age["status"] == "stale" and report["verdict"] == "pass":
            report["verdict"] = "inconclusive"
    return report


def check(
    pack: Path,
    export: Path | None,
    full_cef: Path | None = None,
    *,
    baseline: Path | None = None,
    dns: dns_review.Options | None = None,
    sessions: bool = False,
    counts: count_windows.Options | None = None,
    max_days: int | None = None,
    observed_at: tuple[int, ...] = (),
) -> dict[str, Any]:
    """Use the original typed plan as the oracle and hash the exact parser input."""
    names: tuple[str, ...] = ("export",) if export is not None else ()
    if baseline is not None:
        names = ("baseline", "candidate")
    if max_days is None:
        if observed_at:
            raise Inconclusive("observation times require --max-days")
    elif type(max_days) is not int or max_days < 1 or len(observed_at) != len(names):
        raise Inconclusive("use a positive age and one observation time per export")
    recipe = read_recipe(pack / "replay.json")
    if sum((sessions or baseline is not None, dns is not None, counts is not None)) > 1:
        raise Inconclusive("select only one review or comparison")
    if sessions and (
        recipe.technique_id not in {"REP-005", "REP-014", "REP-017"}
        or recipe.controls != "both"
        or recipe.duration is not None
        or recipe.param_overrides
    ):
        raise Inconclusive("session review needs one complete REP-005, REP-014 or REP-017 preset")
    if dns is not None:
        if recipe.controls != "both" or recipe.duration or recipe.param_overrides:
            raise Inconclusive("DNS review needs one complete default preset with both controls")
        try:
            dns.validate(recipe.technique_id)
        except ValueError:
            raise Inconclusive("check DNS technique and threshold options") from None
    keys = (*_NETWORK, "spt") if sessions else FIELDS.get(recipe.technique_id)
    if counts is not None:
        if recipe.controls != "both" or recipe.duration is not None or recipe.param_overrides:
            raise Inconclusive("count review needs a complete preset with both controls")
        try:
            counts.validate(recipe.technique_id)
        except ValueError:
            raise Inconclusive("check count technique, windows and threshold") from None
        keys = (*_NETWORK, "action")
    if keys is None:
        raise Inconclusive("unsupported technique")
    if recipe.schema_version != "1.1" or recipe.event_count <= 0:
        raise Inconclusive("requires 1.1 plan evidence")
    if recipe.event_count > MAX_EVIDENCE_EVENTS and full_cef is None:
        raise Inconclusive("sampled plan requires a complete render via --full-cef")
    catalog = load_catalog(TECHNIQUE_CATALOG)
    settings = Settings(vendor=recipe.vendor)
    replay, plan = replay_with_plan(pack, catalog, settings)
    if (
        replay.warning
        or not replay.matches
        or not replay.artifacts_match
        or replay.changed_components != []
    ):
        raise Inconclusive("plan, artifact or validation component drift")
    raw_result = (pack / "result.json").read_bytes()
    load_evidence(raw_result)  # Reject duplicate keys before strict JSON enum validation.
    result = ValidationResult.model_validate_json(raw_result, strict=True)
    manifest = RunManifest.model_validate(
        load_evidence((pack / "manifest.json").read_bytes()), strict=True
    )
    age = None
    if max_days is not None:
        age = _age(manifest, max_days, dict(zip(names, observed_at, strict=True)), int(time.time()))
    sample = PlanSample.model_validate(load_evidence((pack / "telemetry.json").read_bytes()))
    raw = (pack / "telemetry.cef").read_bytes()
    sample_digest = hashlib.sha256(raw).hexdigest()
    events = plan.events
    indices = sample_indices(len(events))
    sampled = len(indices) < len(events)
    if not (
        result.tier == "plan"
        and result.verdict == Verdict.PASS
        and result.dimensions.get("plan") == "pass"
        and result.dimensions.get("delivery") == result.dimensions.get("detection") == "not_run"
        and result.checks
        and all(item.status != "fail" for item in result.checks)
        and result.seed == recipe.seed
        and result.intensity == recipe.intensity
        and result.run_id
        and result.run_id == manifest.run_id
        and result.technique_id == recipe.technique_id
        and manifest.status == "done"
        and manifest.ended_at
        and manifest.error is None
        and not manifest.partial
        and not plan.truncated
        and sample.truncated == sampled
        and sample.sample_strategy == ("first-middle-last" if sampled else "all")
        and recipe.artifact_sha256
        and recipe.artifact_sha256["telemetry.cef"] == sample_digest
        and sample.sample_count == len(sample.events) == len(indices)
        and sample.original_count
        == manifest.planned_event_count
        == result.expected_events
        == result.observed_events
        == recipe.event_count
    ):
        raise Inconclusive("requires a complete passing plan pack")
    expected_digest = (
        plan_digest([events[i] for i in indices]) if sampled else replay.observed_sha256
    )
    if plan_digest(sample.events) != expected_digest:
        raise Inconclusive("plan sample disagrees with replay")

    local_keys = (*keys, "session_id") if sessions else keys
    orchestrator = Orchestrator(catalog, settings)
    verify_plan(orchestrator, plan, manifest, result)
    if full_cef is not None:
        digest, rows = _full_input(
            full_cef,
            orchestrator,
            events,
            indices,
            sample_digest,
            local_keys if export is None else None,
        )
    else:
        digest = sample_digest
        lines = raw.decode("utf-8").splitlines()
        if len(lines) != len(events):
            raise Inconclusive("requires complete CEF input")
        if export is None:
            rows = _local(lines, orchestrator.profile, recipe.vendor, events, local_keys)

    report: dict[str, Any] = dict(
        source="local" if export is None else "export",
        detection="not_run",
        run_id=result.run_id,
        technique=recipe.technique_id,
        vendor=recipe.vendor,
        input="full_render" if full_cef is not None else "pack",
        sample_count=sample.sample_count,
        sample_sha256=sample_digest,
        telemetry_sha256=digest,
        plan_sha256=replay.observed_sha256,
    )
    if export is not None:
        candidate, digest_after = _read_export(export, digest)
        report["parser"] = candidate.parser
        rows = candidate.events
    elif baseline is not None:
        raise Inconclusive("comparison requires a candidate export")
    if baseline is None:
        if export is not None:
            report.update(parser_revision=candidate.parser_revision, export_sha256=digest_after)
        report.update(_compare(events, rows, keys, sessions=sessions))
        if counts is not None:
            report.update(parser_verdict=report["verdict"], delivery="not_run")
            if report["parser_verdict"] == "pass":
                report["count_review"] = count_windows.evaluate(plan, rows, counts)
                report["verdict"] = report["count_review"]["verdict"]
        if dns is not None:
            report.update(parser_verdict=report["verdict"], delivery="not_run")
            if report["parser_verdict"] == "pass":
                report["dns_review"] = dns_review.evaluate(plan, rows, dns)
                report["verdict"] = report["dns_review"]["verdict"]
        return _dated(report, age)

    original, digest_before = _read_export(baseline, digest)
    if original.parser != candidate.parser or original.parser_revision == candidate.parser_revision:
        raise Inconclusive("expected two distinct revisions of the same parser")
    before: Faults = {}
    after: Faults = {}
    old = _compare(events, original.events, keys, before, sessions=sessions)
    new = _compare(events, candidate.events, keys, after, sessions=sessions)
    changes = compare_faults(before, after)
    report.update(
        source="comparison",
        baseline=dict(old, parser_revision=original.parser_revision, export_sha256=digest_before),
        candidate=dict(new, parser_revision=candidate.parser_revision, export_sha256=digest_after),
        changes=changes,
        regression=bool(changes["newly_broken"]),
        verdict=new["verdict"],
    )
    if sessions:
        report.update(delivery="not_run", native_session_id="not_established")
        if all("observed_groups" in side.get("session_review", {}) for side in (old, new)):
            pairs = session_review.compare(events, original.events, candidate.events)
            report["session_changes"] = pairs
            report["regression"] = any(group["newly_broken"]["pairs"] for group in pairs.values())
        else:
            report.update(session_changes=None, reason="session comparison unassessed")
            if not report["regression"]:
                report["regression"] = None
            if new["verdict"] == "pass":
                report["verdict"] = "inconclusive"
    return _dated(report, age)


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pack", type=Path, help="trusted unpacked plan evidence directory")
    source = cli.add_mutually_exclusive_group(required=True)
    source.add_argument("--local", action="store_true", help="parse locally rendered synthetic CEF")
    source.add_argument(
        "--export", action=Once, type=Path, help="complete normalized parser export JSON"
    )
    source.add_argument(
        "--compare",
        action=Once,
        type=Path,
        nargs=2,
        metavar=("BASELINE", "CANDIDATE"),
        help="compare two revisions of one parser on the same complete CEF input",
    )
    cli.add_argument(
        "--full-cef",
        action=Once,
        type=Path,
        help="complete file-only render, required for a sampled plan",
    )
    cli.add_argument(
        "--count-review", action="store_true", help="Check REP-002, REP-003 or REP-010 counts"
    )
    cli.add_argument(
        "--window-range",
        action="store_true",
        help="Find the separating window range with --count-review",
    )
    cli.add_argument("--window-seconds", type=int, action="append", help="Repeat for count windows")
    cli.add_argument("--threshold", type=int, action="append", help="One minimum count to match")
    cli.add_argument(
        "--session-review",
        action="store_true",
        help="Check session membership on REP-005, REP-014 or REP-017",
    )
    cli.add_argument(
        "--dns-review",
        action="store_true",
        help="Check draft DNS conditions on a passing REP-016 or REP-020 parse",
    )
    cli.add_argument(
        "--min-nx-ratio",
        action="append",
        type=float,
        help="REP-016 minimum NXDOMAIN share (default 0.25)",
    )
    cli.add_argument(
        "--history-seconds",
        action="append",
        type=int,
        help="REP-020 lookback in seconds (default 30 days)",
    )
    cli.add_argument(
        "--max-days", type=int, action=Once, help="Maximum age of the plan and parser exports"
    )
    cli.add_argument(
        "--observed-at",
        type=int,
        action="append",
        default=[],
        help="Unix seconds for one export. Repeat in baseline then candidate order with --compare",
    )
    args = cli.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise Inconclusive("supply each evidence source and age limit once")
        baseline, export = args.compare or (None, args.export)
        counts = None
        if args.count_review:
            if args.threshold and len(args.threshold) > 1:
                raise Inconclusive("choose one count threshold")
            counts = count_windows.Options(
                tuple(args.window_seconds or [60]),
                args.threshold[0] if args.threshold else None,
                window_range=args.window_range,
            )
        elif args.window_seconds or args.threshold or args.window_range:
            raise Inconclusive("count options require --count-review")
        dns = None
        if args.dns_review:
            if len(args.min_nx_ratio or []) > 1 or len(args.history_seconds or []) > 1:
                raise Inconclusive("provide each DNS threshold once")
            dns = dns_review.Options(
                args.min_nx_ratio[0] if args.min_nx_ratio else None,
                args.history_seconds[0] if args.history_seconds else None,
            )
        elif args.min_nx_ratio is not None or args.history_seconds is not None:
            raise Inconclusive("threshold options require --dns-review")
        report = check(
            args.pack,
            export,
            args.full_cef,
            baseline=baseline,
            dns=dns,
            sessions=args.session_review,
            counts=counts,
            max_days=args.max_days,
            observed_at=tuple(args.observed_at),
        )
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, Inconclusive) else "invalid or unreadable evidence"
        report = dict(verdict="inconclusive", reason=reason, detection="not_run")
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
