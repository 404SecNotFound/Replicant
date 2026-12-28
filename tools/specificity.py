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
"""Generate and score a small synthetic REP-001 benchmark entirely from local files."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from replicant.validation.sources.file import parse_cef_line
from tools.evidence_json import load_evidence
from tools.review_inputs import Once

PLAN_GROUPS = 6
START = DEFAULT_ANCHOR_EPOCH + 900
END = START + 1800
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Key = tuple[str, str, int]
AlertTimes = dict[Key, list[int]]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Alert(Record):
    alert_id: Name
    src: Name
    dst: Name
    dpt: int
    fired_at: int

    @property
    def key(self) -> Key:
        return self.src, self.dst, self.dpt


class Event(Record, frozen=True):
    """Fields available to the numeric rule. Never derive exported rows from truth."""

    src: Name
    dst: Name
    dpt: int
    proto: int
    eventtime: int
    out_bytes: int


class Export(Record):
    telemetry_sha256: Name
    parsed_events: int = Field(ge=0)
    rule: Name
    rule_revision: Name
    parser_revision: Name
    observed_from: int
    observed_through: int
    complete: bool
    alerts: list[Alert]
    events: list[Event] | None = None  # Legacy exports can still be scored individually.


def dataset(seed: int) -> tuple[bytes, dict[str, Any]]:
    telemetry, truth, _ = _fixture(seed)
    return telemetry, truth


def _fixture(seed: int, *, ongoing: bool = False) -> tuple[bytes, dict[str, Any], list[Event]]:
    """Assign synthetic entities without revealing the answer in a CEF custom field."""
    if not 0 <= seed <= 2**32 - 1:
        raise ValueError("seed must be an unsigned 32-bit integer")
    rng = random.Random(seed)
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG))
    hosts = rng.sample(orch.entities.internal_hosts, 30)
    destinations = rng.sample(orch.entities.adversary_external, 30)
    events: list[EventRecord] = []
    cases = []
    for group in range(PLAN_GROUPS):
        plan = orch.build_plan(
            RunRequest(
                technique_id="REP-001",
                intensity="medium",
                seed=seed + group,
                duration="45m",
                anchor_epoch=DEFAULT_ANCHOR_EPOCH,
                no_send=True,
            )
        )
        regular = [e for e in plan.events if e.control == "positive"]
        irregular = [e for e in plan.events if e.control == "negative"]
        callbacks = [e for e in regular if START <= e.eventtime < END]
        continuous = [e for e in regular if e.eventtime < END]
        # Only the optional queue challenge gives positive cases matching history.
        for role, stream, positive in (
            ("ongoing", continuous, True) if ongoing else ("callback", callbacks, True),
            ("minimum", callbacks[:8], True),
            ("below_minimum", callbacks[:7], False),
            # The final irregular callback is normalized to the exclusive
            # endpoint. Float summation can put it at END - 1 after truncation.
            # Exclude just that callback by position on every Python version.
            ("workstation", [e for e in irregular[:-1] if e.eventtime < END], False),
            ("scheduled_service", continuous, False),
        ):
            src, dst = hosts.pop(), destinations.pop()
            cases.append(
                dict(
                    src=src,
                    dst=dst,
                    dpt=stream[0].dpt,
                    role=role,
                    positive=positive,
                    # Warm-up never counts toward the evaluation minimum.
                    eligible=callbacks[7].eventtime if positive else None,
                )
            )
            events.extend(e.model_copy(update={"src": src, "dst": dst}) for e in stream)
    rng.shuffle(events)
    events.sort(key=lambda e: e.eventtime)
    lines = [
        orch.render_line(e.model_copy(update={"session_id": i})) for i, e in enumerate(events, 1)
    ]
    telemetry = ("\n".join(lines) + "\n").encode()
    truth = dict(
        seed=seed,
        telemetry_sha256=hashlib.sha256(telemetry).hexdigest(),
        events=len(events),
        warmup_start=DEFAULT_ANCHOR_EPOCH,
        evaluation_start=START,
        evaluation_end_exclusive=END,
        cases=cases,
    )
    expected = [Event.model_validate(e, from_attributes=True) for e in events]
    return telemetry, truth, expected


def reference(telemetry: bytes) -> Export:
    """Numeric spec fixture using only rendered CEF in the evaluation interval."""
    return _numeric(telemetry, minimum=8, revision="1")


def _numeric(telemetry: bytes, *, minimum: int, revision: str, missing: bool = False) -> Export:
    """Evaluate the numeric fixture on CEF alone. The exercise varies the sample minimum."""
    groups: dict[Key, list[tuple[int, int]]] = defaultdict(list)
    events: list[Event] = []
    lines = telemetry.decode().splitlines()
    if missing:
        # Simulate one missing parser row, keeping the source digest unchanged.
        lines.pop()
    for line in lines:
        row = parse_cef_line(line)
        event = Event(
            src=row["src"],
            dst=row["dst"],
            dpt=int(row["dpt"]),
            proto=int(row["proto"]),
            eventtime=int(row["FTNTFGTeventtime"]),
            out_bytes=int(row["out"]),
        )
        events.append(event)
        if START <= event.eventtime < END and event.proto in (6, 17):
            groups[event.src, event.dst, event.dpt].append((event.eventtime, event.out_bytes))

    def cv(values: list[int]) -> float:
        mean = statistics.fmean(values)
        return statistics.pstdev(values) / mean if mean else math.inf

    alerts: list[Alert] = []
    for (src, dst, port), rows in groups.items():
        rows.sort()
        gaps = [b[0] - a[0] for a, b in zip(rows, rows[1:], strict=False)]
        if len(rows) >= minimum and cv(gaps) <= 0.25 and cv([r[1] for r in rows]) <= 0.8:
            alerts.append(
                Alert(
                    alert_id=f"fixture-{len(alerts)}", src=src, dst=dst, dpt=port, fired_at=END - 1
                )
            )
    return Export(
        telemetry_sha256=hashlib.sha256(telemetry).hexdigest(),
        parsed_events=len(events),
        events=events,
        rule="numeric fixture",
        rule_revision=revision,
        parser_revision="replicant local CEF",
        observed_from=DEFAULT_ANCHOR_EPOCH,
        observed_through=END - 1,
        complete=not missing,
        alerts=alerts,
    )


def _measure(
    truth: dict[str, Any], export: Export, expected: list[Event] | None
) -> tuple[dict[str, Any], AlertTimes]:
    """Score only a complete evaluation with a known denominator."""
    if not (
        export.complete
        and export.telemetry_sha256 == truth["telemetry_sha256"]
        and export.parsed_events == truth["events"]
        and export.observed_from <= DEFAULT_ANCHOR_EPOCH
        and export.observed_through >= END - 1
    ):
        raise ValueError("missing, incomplete or mismatched observation")
    first_event: dict[Key, int] = {}
    rows = expected if expected is not None else export.events
    if rows is not None:
        for event in rows:
            key = (event.src, event.dst, event.dpt)
            first_event[key] = min(first_event.get(key, END), event.eventtime)
    cases = {(c["src"], c["dst"], c["dpt"]): c for c in truth["cases"]}
    matches: AlertTimes = {key: [] for key in cases}
    ids: set[str] = set()
    warmup = 0
    for a in export.alerts:
        if a.alert_id in ids or a.key not in cases or not DEFAULT_ANCHOR_EPOCH <= a.fired_at < END:
            raise ValueError("duplicate ID, unknown entity or alert outside benchmark")
        ids.add(a.alert_id)
        if rows is not None and a.fired_at < first_event.get(a.key, END):
            raise ValueError("alert cannot be attributed to an observed entity")
        if cases[a.key]["positive"] and a.fired_at < cases[a.key]["eligible"]:
            raise ValueError("positive alert precedes the eighth callback")
        if a.fired_at < START:
            warmup += 1
            continue
        matches[a.key].append(a.fired_at)

    positives = [k for k, c in cases.items() if c["positive"]]
    benign = [k for k, c in cases.items() if not c["positive"]]
    false = Counter({k: len(matches[k]) for k in benign if matches[k]})
    misses = [k for k in positives if not matches[k]]
    hours = len(benign) * (END - START) / 3600
    latency = sorted(min(matches[k]) - cases[k]["eligible"] for k in positives if matches[k])

    def percentile(p: float) -> int | None:
        return latency[math.ceil(len(latency) * p) - 1] if latency else None

    metrics = dict(
        scope="Synthetic REP-001 fixture only",
        seed=truth["seed"],
        telemetry_sha256=export.telemetry_sha256,
        rule=export.rule,
        rule_revision=export.rule_revision,
        parser_revision=export.parser_revision,
        positive_cases=len(positives),
        missed_positive_cases=misses,
        benign_entities=len(benign),
        benign_entity_hours=hours,
        false_alerts=false.total(),
        false_alerts_per_1000_benign_entity_hours=false.total() * 1000 / hours,
        false_alerts_by_role={
            role: sum(false[k] for k in benign if cases[k]["role"] == role)
            for role in sorted({cases[k]["role"] for k in benign})
        },
        benign_entities_alerted=len(false),
        warmup_alerts_excluded=warmup,
        repeat_alerts=sum(max(0, len(ts) - 1) for ts in matches.values()),
        seconds_from_eighth_callback=dict(
            n=len(latency), p50=percentile(0.5), p95=percentile(0.95)
        ),
    )
    return metrics, matches


def score(
    truth: dict[str, Any], export: Export, expected: list[Event] | None = None
) -> dict[str, Any]:
    return _measure(truth, export, expected)[0]


def _positive_change(
    case: dict[str, Any],
    before: list[int],
    after: list[int],
    limits: dict[str, int],
) -> dict[str, Any] | None:
    """Compare first-alert delay and any further alerts on a retained positive."""
    old_delay = min(before) - case["eligible"]
    new_delay = min(after) - case["eligible"]
    delay = new_delay - old_delay
    repeats = len(after) - len(before)
    if not delay and not repeats:
        return None
    exceeded = []
    if "max_delay_increase" in limits and delay > limits["max_delay_increase"]:
        exceeded.append("delay")
    if "max_extra_repeats" in limits and repeats > limits["max_extra_repeats"]:
        exceeded.append("repeats")
    return dict(
        src=case["src"],
        dst=case["dst"],
        dpt=case["dpt"],
        role=case["role"],
        baseline_delay_seconds=old_delay,
        candidate_delay_seconds=new_delay,
        delay_delta_seconds=delay,
        baseline_repeats=len(before) - 1,
        candidate_repeats=len(after) - 1,
        repeat_delta=repeats,
        exceeded=exceeded,
    )


def relative_summary(pair: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Summarize only increases on cases detected by both revisions."""
    limits = pair.get("limits", {})
    changes = pair.get("positive_changes", [])
    shared = pair["compared_positives"]
    checks = {}
    for name, key in (
        ("delay_increase", "delay_delta_seconds"),
        ("extra_repeats", "repeat_delta"),
    ):
        maximum = limits.get(f"max_{name}")
        if maximum is None:
            continue
        # Unchanged positives do not appear in positive_changes. Keep them
        # in the denominator and report zero when every change improves.
        increases = [row[key] for row in changes if row[key] > 0]
        exceeded = sum(value > maximum for value in increases)
        checks[name] = dict(
            maximum=maximum,
            observed=max(increases, default=0) if shared else None,
            evaluated=shared,
            exceeded=exceeded,
            passed=not exceeded if shared else None,
        )
    return checks


def _positive_checks(
    truth: dict[str, Any], matches: AlertTimes, limits: dict[str, int]
) -> list[dict[str, Any]] | None:
    """Check each detected positive independently, including recovered cases."""
    delay_limit = limits.get("max_delay_seconds")
    repeat_limit = limits.get("max_positive_repeats")
    if delay_limit is None and repeat_limit is None:
        return None
    checks = []
    for case in truth["cases"]:
        key = case["src"], case["dst"], case["dpt"]
        if not case["positive"] or not matches[key]:
            continue
        delay = min(matches[key]) - case["eligible"]
        repeats = len(matches[key]) - 1
        exceeded = []
        if delay_limit is not None and delay > delay_limit:
            exceeded.append("delay")
        if repeat_limit is not None and repeats > repeat_limit:
            exceeded.append("repeats")
        checks.append(
            dict(
                src=key[0],
                dst=key[1],
                dpt=key[2],
                role=case["role"],
                delay_seconds=delay,
                repeats=repeats,
                exceeded=exceeded,
            )
        )
    return checks


def _positive_summary(
    checks: list[dict[str, Any]], limits: dict[str, int]
) -> dict[str, dict[str, Any]]:
    """Summarize detected positives without exporting case identities."""
    result = {}
    for name in ("delay_seconds", "positive_repeats"):
        maximum = limits.get(f"max_{name}")
        if maximum is None:
            continue
        field = "repeats" if name == "positive_repeats" else name
        values = [case[field] for case in checks]
        exceeded = sum(value > maximum for value in values)
        result[name] = dict(
            maximum=maximum,
            observed=max(values, default=None),
            evaluated=len(values),
            exceeded=exceeded,
            passed=not exceeded if values else None,
        )
    return result


def _candidate_checks(
    metrics: dict[str, Any], limits: dict[str, int]
) -> dict[str, dict[str, int | bool]]:
    """Check absolute totals even if both revisions have the same misses or noise."""
    checks = {}
    for name, observed in (
        ("missed_positives", len(metrics["missed_positive_cases"])),
        ("false_alerts", metrics["false_alerts"]),
    ):
        maximum = limits.get(f"max_{name}")
        if maximum is not None:
            checks[name] = dict(maximum=maximum, observed=observed, passed=observed <= maximum)
    return checks


def compare(
    truth: dict[str, Any],
    expected: list[Event],
    baseline: Export,
    candidate: Export,
    *,
    max_delay_increase: int | None = None,
    max_extra_repeats: int | None = None,
    max_missed_positives: int | None = None,
    max_false_alerts: int | None = None,
    max_delay_seconds: int | None = None,
    max_positive_repeats: int | None = None,
) -> dict[str, Any]:
    """Measure regressions per entity so a gain cannot cancel another case's loss."""
    limits = _limits(
        max_delay_increase,
        max_extra_repeats,
        max_missed_positives,
        max_false_alerts,
        max_delay_seconds,
        max_positive_repeats,
    )
    if baseline.rule != candidate.rule or baseline.rule_revision == candidate.rule_revision:
        raise ValueError("expected two distinct revisions of the same rule")
    if baseline.parser_revision != candidate.parser_revision:
        raise ValueError("parser revision changed")
    if (baseline.observed_from, baseline.observed_through) != (
        candidate.observed_from,
        candidate.observed_through,
    ):
        raise ValueError("query windows differ")

    rows = Counter(expected)

    def measure(side: str, export: Export) -> tuple[dict[str, Any], AlertTimes]:
        if export.events is None or Counter(export.events) != rows:
            raise ValueError(f"{side} parsed events missing or mismatched")
        try:
            return _measure(truth, export, expected)
        except ValueError as exc:
            raise ValueError(f"{side} {exc}") from exc

    old, before = measure("baseline", baseline)
    new, after = measure("candidate", candidate)
    changes = []
    positive_changes = []
    compared = 0
    for c in truth["cases"]:
        key = c["src"], c["dst"], c["dpt"]
        a, b = len(before[key]), len(after[key])
        if c["positive"]:
            if a and b:
                compared += 1
                detail = _positive_change(c, before[key], after[key], limits)
                if detail:
                    positive_changes.append(detail)
                continue
            if not a and not b:
                continue
            change = "missed_positive" if a else "recovered_positive"
        else:
            if a == b:
                continue
            change = "more_false_alerts" if b > a else "fewer_false_alerts"
        changes.append(
            dict(
                src=key[0],
                dst=key[1],
                dpt=key[2],
                role=c["role"],
                change=change,
                baseline_alerts=a,
                candidate_alerts=b,
            )
        )
    worse = any(c["change"] in ("missed_positive", "more_false_alerts") for c in changes)
    worse = worse or any(row["exceeded"] for row in positive_changes)
    positives = _positive_checks(truth, after, limits)
    worse = worse or any(row["exceeded"] for row in positives or [])
    checks = _candidate_checks(new, limits)
    worse = worse or any(not c["passed"] for c in checks.values())
    result: dict[str, Any] = dict(
        verdict="regression" if worse else "no_regression",
        observed_from=baseline.observed_from,
        observed_through=baseline.observed_through,
        baseline=old,
        candidate=new,
        changes=changes,
    )
    if positives is not None:
        result["positive_checks"] = positives
        if not positives and not worse:
            result.update(verdict="inconclusive", reason="no candidate positive alerts to measure")
    if checks:
        result["candidate_checks"] = checks
    relative = max_delay_increase is not None or max_extra_repeats is not None
    if positive_changes or relative:
        result.update(positive_changes=positive_changes, compared_positives=compared)
    if limits:
        result["limits"] = limits
        if relative and not compared and not worse:
            result.update(verdict="inconclusive", reason="no shared positive alerts to compare")
    return result


def _limits(
    max_delay_increase: int | None,
    max_extra_repeats: int | None,
    max_missed_positives: int | None,
    max_false_alerts: int | None,
    max_delay_seconds: int | None = None,
    max_positive_repeats: int | None = None,
) -> dict[str, int]:
    limits = {}
    for name, value in (
        ("max_delay_increase", max_delay_increase),
        ("max_extra_repeats", max_extra_repeats),
        ("max_missed_positives", max_missed_positives),
        ("max_false_alerts", max_false_alerts),
        ("max_delay_seconds", max_delay_seconds),
        ("max_positive_repeats", max_positive_repeats),
    ):
        if value is not None:
            if type(value) is not int or value < 0:
                raise ValueError("alert limits must be nonnegative integers")
            limits[name] = value
    return limits


def _read_export(path: Path, side: str) -> tuple[Export, str]:
    data = path.read_bytes()
    try:
        return Export.model_validate(load_evidence(data)), hashlib.sha256(data).hexdigest()
    except ValueError as exc:
        raise ValueError(f"invalid {side} export") from exc


def _comparison(
    truth: dict[str, Any], expected: list[Event], before: Path, after: Path, **limits: int
) -> dict[str, Any]:
    baseline, first = _read_export(before, "baseline")
    candidate, second = _read_export(after, "candidate")
    try:
        result = compare(truth, expected, baseline, candidate, **limits)
    except ValueError as exc:
        return dict(verdict="inconclusive", reason=str(exc))
    result["export_sha256"] = dict(baseline=first, candidate=second)
    return result


def _exercise(
    root: Path, data: bytes, truth: dict[str, Any], expected: list[Event]
) -> dict[str, Any]:
    """Test the comparator, including the identity of every affected synthetic tuple."""
    cases: dict[str, Any] = {}
    rows = [
        "# REP-001 synthetic regression exercise",
        "",
        f"Seed {truth['seed']}. Local numeric examples only. No SIEM or reviewer measurements.",
        "",
        "| Case | Minimum | Expected | Observed | Check |",
        "| --- | ---: | --- | --- | --- |",
    ]
    for name, minimum, verdict, role in (
        ("unchanged", 8, "no_regression", None),
        ("missed", 9, "regression", "minimum"),
        ("noisy", 7, "regression", "below_minimum"),
        ("incomplete", 8, "inconclusive", None),
    ):
        candidate = _numeric(
            data, minimum=minimum, revision=f"exercise-{name}", missing=name == "incomplete"
        )
        path = root / f"{name}.json"
        path.write_text(candidate.model_dump_json(indent=2) + "\n", encoding="utf-8")
        report = _comparison(truth, expected, root / "reference.json", path)
        (root / f"{name}.comparison.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        observed = report["verdict"]
        matched = observed == verdict
        if name == "incomplete":
            # A different input error must not satisfy the missing-telemetry control.
            matched = (
                matched and report.get("reason") == "candidate parsed events missing or mismatched"
            )
        elif matched:
            changes = [
                dict(
                    src=c["src"],
                    dst=c["dst"],
                    dpt=c["dpt"],
                    role=role,
                    change="missed_positive" if c["positive"] else "more_false_alerts",
                    baseline_alerts=int(c["positive"]),
                    candidate_alerts=int(not c["positive"]),
                )
                for c in truth["cases"]
                if c["role"] == role
            ]
            matched = (
                (role is None or len(changes) == 6)
                and report["changes"] == changes
                and report["baseline"]["missed_positive_cases"] == []
                and report["baseline"]["false_alerts"] == 6
                and report["baseline"]["false_alerts_by_role"].get("scheduled_service") == 6
            )
        cases[name] = dict(expected=verdict, observed=observed, matched=matched)
        check = "pass" if matched else "fail"
        rows.append(
            f"| [{name}]({name}.comparison.json) | {minimum} | {verdict} | {observed} | {check} |"
        )

    rows.extend(
        [
            "",
            "The reference should also alert on six scheduled services. A matching comparison",
            "can still contain that noise. The nine-event example loses eight-event positives.",
            "The seven-event example adds alerts on benign boundary cases. A missing parsed",
            "row makes the last comparison inconclusive. Inspect the linked JSON for details.",
        ]
    )
    (root / "EXERCISE.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    summary = dict(
        scope="Synthetic REP-001 checker exercise only",
        status="pass" if all(c["matched"] for c in cases.values()) else "fail",
        seed=truth["seed"],
        telemetry_sha256=truth["telemetry_sha256"],
        cases=cases,
    )
    (root / "exercise.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _role_limits(options: list[list[str]], truth: dict[str, Any]) -> dict[str, int]:
    benign = {case["role"] for case in truth["cases"] if not case["positive"]}
    limits = {}
    for role, raw in options:
        if role not in benign or role in limits:
            raise ValueError("specify each known benign role at most once")
        if not raw.isascii() or not raw.isdecimal():
            raise ValueError("role limits must be nonnegative integers")
        limits[role] = int(raw)
    return limits


def role_checks(counts: dict[str, int], limits: dict[str, int]) -> dict[str, dict[str, Any]]:
    """Evaluate absolute limits using verified per-role candidate counts."""
    return {
        role: dict(maximum=maximum, observed=counts[role], passed=counts[role] <= maximum)
        for role, maximum in limits.items()
    }


def _check_roles(report: dict[str, Any], limits: dict[str, int], *, comparison: bool) -> None:
    """Use only verified observations. An incomplete export has no measured zeroes."""
    if not limits:
        return
    metrics = report.get("candidate") if comparison else report
    if metrics is None:
        return
    checks = role_checks(metrics["false_alerts_by_role"], limits)
    report["role_checks"] = checks
    if any(not check["passed"] for check in checks.values()):
        report["verdict"] = "regression" if comparison else "fail"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", type=int, default=1337)
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--compare",
        type=Path,
        nargs=2,
        metavar=("BASELINE", "CANDIDATE"),
        help="compare two rule revisions on the same parsed fixture",
    )
    action.add_argument(
        "--exercise",
        action="store_true",
        help="build and check four synthetic rule comparisons in a new directory",
    )
    action.add_argument("--score", type=Path, help="score an existing export instead of building")
    parser.add_argument(
        "--max-delay-increase",
        type=int,
        action=Once,
        metavar="SECONDS",
        help="allowed first-alert delay increase per retained positive with --compare",
    )
    parser.add_argument(
        "--max-extra-repeats",
        type=int,
        action=Once,
        metavar="COUNT",
        help="allowed increase in repeat alerts per retained positive with --compare",
    )
    parser.add_argument(
        "--max-missed-positives",
        type=int,
        action=Once,
        metavar="COUNT",
        help="maximum missed positive cases in the scored export or candidate",
    )
    parser.add_argument(
        "--max-false-alerts",
        type=int,
        action=Once,
        metavar="COUNT",
        help="maximum benign alerts including repeats in the scored export or candidate",
    )
    parser.add_argument(
        "--max-role-alerts",
        nargs=2,
        metavar=("ROLE", "COUNT"),
        action="append",
        default=[],
        help="Maximum alerts for a benign fixture role. Repeat for distinct roles.",
    )
    parser.add_argument(
        "--max-delay-seconds",
        type=int,
        action=Once,
        metavar="SECONDS",
        help="Maximum first-alert delay from the eighth callback per detected positive",
    )
    parser.add_argument(
        "--max-positive-repeats",
        type=int,
        action=Once,
        metavar="COUNT",
        help="Maximum additional alerts per detected positive in the scored export or candidate",
    )
    args = parser.parse_args()
    root = args.directory
    absolute = bool(args.max_role_alerts) or any(
        value is not None
        for value in (
            args.max_missed_positives,
            args.max_false_alerts,
            args.max_delay_seconds,
            args.max_positive_repeats,
        )
    )
    try:
        if getattr(args, "repeated", False):
            raise ValueError("provide each limit once")
        limits = _limits(
            args.max_delay_increase,
            args.max_extra_repeats,
            args.max_missed_positives,
            args.max_false_alerts,
            args.max_delay_seconds,
            args.max_positive_repeats,
        )
        if not args.compare and (
            args.max_delay_increase is not None or args.max_extra_repeats is not None
        ):
            raise ValueError("relative delay and repeat limits require --compare")
        if absolute and not (args.compare or args.score):
            raise ValueError("candidate limits require --score or --compare")
        data, truth, expected = _fixture(args.seed)
        roles = _role_limits(args.max_role_alerts, truth)
        if args.score or args.compare:
            if (root / "telemetry.cef").read_bytes() != data or load_evidence(
                (root / "truth.json").read_bytes()
            ) != truth:
                raise ValueError("benchmark input changed, check generator revision and seed")
            if args.compare:
                baseline, candidate = args.compare
                result = _comparison(truth, expected, baseline, candidate, **limits)
                _check_roles(result, roles, comparison=True)
                print(json.dumps(result, indent=2))
                return {"no_regression": 0, "regression": 1, "inconclusive": 2}[result["verdict"]]
            export, digest = _read_export(args.score, "score")
            if absolute and export.events is None:
                raise ValueError("candidate limits require complete parsed events")
            if export.events is not None and Counter(export.events) != Counter(expected):
                raise ValueError("parsed events differ from the fixture")
            if absolute:
                metrics, matches = _measure(truth, export, expected)
                checks = _candidate_checks(metrics, limits)
                positives = _positive_checks(truth, matches, limits)
                failed = any(not c["passed"] for c in checks.values()) or any(
                    row["exceeded"] for row in positives or []
                )
                if checks:
                    metrics["candidate_checks"] = checks
                metrics.update(export_sha256=digest, verdict="fail" if failed else "pass")
                if positives is not None:
                    metrics.update(positive_checks=positives, limits=limits)
                    if not positives and not failed:
                        metrics.update(
                            verdict="inconclusive", reason="no positive alerts to measure"
                        )
                _check_roles(metrics, roles, comparison=False)
                print(json.dumps(metrics, indent=2))
                return {"pass": 0, "fail": 1, "inconclusive": 2}[metrics["verdict"]]
        else:
            root.mkdir(parents=True, exist_ok=False)
            (root / "telemetry.cef").write_bytes(data)
            (root / "truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
            export = reference(data)
            (root / "reference.json").write_text(
                export.model_dump_json(indent=2) + "\n", encoding="utf-8"
            )
            if args.exercise:
                summary = _exercise(root, data, truth, expected)
                print(json.dumps(summary, indent=2))
                return int(summary["status"] != "pass")
        print(json.dumps(score(truth, export, expected), indent=2))
        return 0
    except (OSError, ValueError) as exc:
        if args.compare or (args.score and absolute):
            reason = "cannot read evidence" if isinstance(exc, OSError) else str(exc)
            print(json.dumps(dict(verdict="inconclusive", reason=reason)))
        else:
            print(f"inconclusive: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
