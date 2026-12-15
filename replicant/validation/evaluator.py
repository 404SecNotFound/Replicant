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
"""Deterministic, I/O-free validation evaluators."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from itertools import groupby, zip_longest
from typing import Any

from replicant.core.models import EventRecord
from replicant.entities.model import EntityModel
from replicant.scenario.engine import ScenarioPlan
from replicant.validation.context import compare_context, contextual
from replicant.validation.contract import MeasurementAxis, ValidationContract
from replicant.validation.receipt import Receipt
from replicant.validation.relationships import COMPARISONS
from replicant.validation.sources.base import Alert, DetectionScope
from replicant.validation.verdict import (
    DimensionStatus,
    ValidationCheck,
    ValidationResult,
    Verdict,
)

PLAN_PROVES = "Tier 0 passed the measured plan checks. Unmeasured controls remain NOT RUN."
PLAN_LIMIT = "Tier 0 does not prove that any event reached a collector or that any detection fired."
INGEST_PROVES = "Tier 1 proves delivery and parseability on this observed receiver path."
INGEST_LIMIT = "Tier 1 does not prove that any SIEM rule fired."

_EXTRA_FIELDS = {
    "FTNTFGTattack": "attack",
    "FTNTFGTattackid": "attackid",
    "FTNTFGTcfgpath": "cfgpath",
    "FTNTFGTduration": "duration",
    "FTNTFGTqname": "qname",
    "FTNTFGTqtype": "qtype",
    "FTNTFGTrcode": "rcode",
    "FTNTFGTreason": "reason",
    "FTNTFGTseverity": "ips_severity",
    "FTNTFGTsrccountry": "srccountry",
    "FTNTFGTtunnelip": "tunnelip",
    "FTNTFGTxid": "xid",
    "cnt": "cnt",
}


def _value(event: EventRecord, field: str) -> Any:
    direct = {
        "src": event.src,
        "spt": event.spt,
        "dst": event.dst,
        "dpt": event.dpt,
        "proto": event.proto,
        "duser": event.duser,
        "rt": event.eventtime,
        "eventtime": event.eventtime,
        "externalId": event.session_id,
        "out": event.out_bytes,
        "in": event.in_bytes,
        "act": event.action,
    }
    if field in direct:
        return direct[field]
    key = _EXTRA_FIELDS.get(field, field.removeprefix("FTNTFGT").lower())
    return event.extra.get(key)


def _groups(events: Sequence[EventRecord], fields: Sequence[str]) -> list[list[EventRecord]]:
    if not fields:
        return [list(events)]
    grouped: dict[tuple[Any, ...], list[EventRecord]] = defaultdict(list)
    for event in events:
        grouped[tuple(_value(event, field) for field in fields)].append(event)
    return list(grouped.values())


def _check(
    check_id: str,
    passed: bool,
    expected: str,
    observed: str,
    detail: str,
) -> ValidationCheck:
    return ValidationCheck(
        id=check_id,
        status="pass" if passed else "fail",
        expected=expected,
        observed=observed,
        detail=detail,
    )


def _axis_check(
    axis: MeasurementAxis,
    positive: list[EventRecord],
    negative: list[EventRecord],
    params: dict[str, Any],
) -> ValidationCheck:
    groups = _groups(positive, axis.group_by)
    parameter = params.get(axis.parameter) if axis.parameter else None
    # Presets with a sampled range promise at least the lower bound.
    if isinstance(parameter, list):
        parameter = parameter[0]
    threshold = float(parameter) * axis.scale if parameter is not None else None
    if axis.metric == "nxdomain_ratio":
        per_epoch = int(params["domains_per_epoch"])
        epochs = int(params["epochs"])
        expected_nx = int(per_epoch * float(params["nx_ratio"]))
        buckets = [positive[i : i + per_epoch] for i in range(0, len(positive), per_epoch)]
        nx = [sum(event.extra.get("rcode") == "NXDOMAIN" for event in group) for group in buckets]
        valid = (
            len(positive) == per_epoch * epochs
            and nx == [expected_nx] * epochs
            and all(e.extra.get("rcode") in {"NXDOMAIN", "NOERROR"} for e in positive)
        )
        return _check(
            f"axis:{axis.id}",
            valid,
            f"{expected_nx}/{per_epoch} NXDOMAIN in each of {epochs} epochs",
            f"NXDOMAIN counts {nx}",
            axis.description,
        )
    if axis.metric == "event_count":
        observed = max((len(group) for group in groups), default=0)
        passed = observed > 0 and (threshold is None or observed >= threshold)
        return _check(
            f"axis:{axis.id}",
            passed,
            f">= {threshold:g}" if threshold is not None else "> 0",
            str(observed),
            axis.description,
        )
    if axis.metric == "distinct":
        assert axis.field is not None
        observed_distinct = max(
            (len({_value(event, axis.field) for event in group} - {None, ""}) for group in groups),
            default=0,
        )
        passed = observed_distinct > 0 and (threshold is None or observed_distinct >= threshold)
        return _check(
            f"axis:{axis.id}",
            passed,
            f">= {threshold:g} distinct" if threshold is not None else "> 0 distinct",
            f"{observed_distinct} distinct",
            axis.description,
        )
    if axis.metric == "sum":
        assert axis.field is not None
        observed_sum = max(
            (sum(float(_value(event, axis.field) or 0) for event in group) for group in groups),
            default=0.0,
        )
        minimum = (threshold or 0.0) * axis.minimum_ratio
        passed = observed_sum > 0 and (threshold is None or observed_sum >= minimum)
        return _check(
            f"axis:{axis.id}",
            passed,
            f">= {minimum:g}",
            f"{observed_sum:g}",
            axis.description,
        )
    if axis.metric == "field_presence":
        assert axis.field is not None
        present = sum(_value(event, axis.field) is not None for event in positive)
        return _check(
            f"axis:{axis.id}",
            present > 0,
            f"{axis.field} present",
            f"present on {present}/{len(positive)} events",
            axis.description,
        )
    if axis.metric == "temporal_span":
        times = [event.eventtime for event in positive]
        span = max(times) - min(times) if times else 0
        return _check(
            f"axis:{axis.id}",
            span > 0,
            "event span > 0 seconds",
            f"{span} seconds",
            axis.description,
        )
    if axis.metric == "ordered_families":
        first: dict[str, int] = {}
        for event in sorted(positive, key=lambda item: item.eventtime):
            family = f"{event.log_type}:{event.subtype}"
            first.setdefault(family, event.eventtime)
        observed_order = sorted(first, key=first.__getitem__)
        wanted = axis.ordered_families
        positions = [observed_order.index(family) for family in wanted if family in observed_order]
        passed = len(positions) == len(wanted) and positions == sorted(positions)
        return _check(
            f"axis:{axis.id}",
            passed,
            " -> ".join(wanted),
            " -> ".join(observed_order),
            axis.description,
        )
    assert axis.metric == "cadence_cv"
    cvs: list[float] = []
    for group in groups:
        times = sorted(event.eventtime for event in group)
        gaps = [right - left for left, right in zip(times, times[1:], strict=False)]
        if len(gaps) >= 2 and statistics.fmean(gaps) > 0:
            cvs.append(statistics.pstdev(gaps) / statistics.fmean(gaps))
    observed_cv = min(cvs) if cvs else math.inf
    jitter = float(params.get(axis.parameter or "", 25.0)) / 100.0
    maximum = max(0.05, (jitter / math.sqrt(3.0)) * 2.0 + 0.03)
    passed = observed_cv <= maximum
    negative_note = ""
    if axis.compare_negative and negative:
        negative_cvs: list[float] = []
        for group in _groups(negative, axis.group_by):
            times = sorted(event.eventtime for event in group)
            gaps = [right - left for left, right in zip(times, times[1:], strict=False)]
            if len(gaps) >= 2 and statistics.fmean(gaps) > 0:
                negative_cvs.append(statistics.pstdev(gaps) / statistics.fmean(gaps))
        negative_cv = min(negative_cvs) if negative_cvs else 0.0
        passed = passed and negative_cv > observed_cv
        negative_note = f"; negative CV={negative_cv:.3f}"
    return _check(
        f"axis:{axis.id}",
        passed,
        f"positive CV <= {maximum:.3f}",
        f"positive CV={observed_cv:.3f}{negative_note}",
        axis.description,
    )


def _window_check(
    contract: ValidationContract, events: list[EventRecord], params: dict[str, Any]
) -> ValidationCheck | None:
    """Enforce full-stream windows only where the preset declares a single interval."""

    window = contract.observation_window
    seconds = window.fixed_seconds
    for name, scale in (
        ("window_s", 1),
        ("window_min", 60),
        ("duration_min", 60),
        ("duration_h", 3600),
        ("session_min", 60),
    ):
        if name in window.parameters:
            seconds = int(params[name]) * scale
            break
    if not seconds or not events or contract.technique_id == "REP-046":
        return None  # The latter includes history before the evaluation interval.
    groups = _groups(events, ["externalId"]) if "session_min" in window.parameters else [events]
    span = max(
        max(e.eventtime for e in group) - min(e.eventtime for e in group) for group in groups
    )
    return _check(
        "observation-window",
        span <= seconds,
        f"<= {seconds} seconds",
        f"{span} seconds",
        window.description,
    )


def _same_controls(positive: list[EventRecord], negative: list[EventRecord]) -> bool:
    """Ignore control labels and the order of records tied at one timestamp."""

    if len(positive) != len(negative):
        return False

    def signatures(events: list[EventRecord]) -> Iterable[tuple[int, Counter[str]]]:
        for timestamp, rows in groupby(events, key=lambda event: event.eventtime):
            yield timestamp, Counter(event.model_dump_json(exclude={"control"}) for event in rows)

    return all(p == n for p, n in zip_longest(signatures(positive), signatures(negative)))


def _separation(
    contract: ValidationContract,
    positive: list[EventRecord],
    negative: list[EventRecord],
    plan: ScenarioPlan,
    axes: list[ValidationCheck],
) -> ValidationCheck:
    """Only credit a discriminator we actually measured. Unequal streams alone prove little."""

    def check(ok: bool, expected: str, observed: str) -> ValidationCheck:
        return _check("control-separated", ok, expected, observed, contract.negative_control.reason)

    if positive and negative:
        if _same_controls(positive, negative):
            return check(False, "distinct controls", "identical records after removing labels")
        tid = contract.technique_id
        params = plan.effective_params
        if tid in COMPARISONS:
            passed, observed = COMPARISONS[tid](plan, positive, negative)
            return check(passed, ", ".join(contract.negative_control.separable_by), observed)
        axis = contract.measurable_axes[0]
        if tid == "REP-001":
            return check(axes[0].status == "pass", "higher benign gap CV", axes[0].observed)
        if tid in {"REP-002", "REP-003", "REP-004", "REP-010"}:
            other = _axis_check(axis, negative, [], params)
            return check(
                axes[0].status == "pass" and other.status == "fail",
                f"benign stream below {axis.id} threshold",
                f"positive {axes[0].observed}, benign {other.observed}",
            )
        if tid == "REP-015":
            unique = [len({e.extra.get("qname") for e in group}) for group in (positive, negative)]
            return check(
                unique[0] > unique[1],
                "lower benign DNS cardinality",
                f"positive {unique[0]}, benign {unique[1]}",
            )
        if tid == "REP-016":
            failed_names = [
                [e.extra.get("qname") for e in rows if e.extra.get("rcode") == "NXDOMAIN"]
                for rows in (positive, negative)
            ]
            ratio = len(failed_names[1]) / len(negative)
            distinct_failed, stale = (len(set(names)) for names in failed_names)
            return check(
                axes[0].status == "pass"
                and len(positive) == len(negative)
                and len({e.src for e in plan.events}) == 1
                and all(e.src and e.extra.get("qname") for e in plan.events)
                and distinct_failed >= 0.95 * len(failed_names[0])
                and 1 <= stale <= 5
                and 0.02 <= ratio <= 0.08
                and all(e.extra.get("rcode") in {"NXDOMAIN", "NOERROR"} for e in negative),
                "distinct failing names vs <=5 benign names with NXDOMAIN fraction 0.02 to 0.08",
                f"positive {distinct_failed}, benign {stale}, benign fraction {ratio:.3f}",
            )
        if tid == "REP-009":
            spans = [
                max(e.eventtime for e in group) - min(e.eventtime for e in group)
                for group in (positive, negative)
            ]
            return check(
                len(positive) == len(negative)
                and spans[0]
                <= params["window_min"] * 60
                < spans[1]
                <= params["baseline_window_min"] * 60,
                "same volume over a longer baseline",
                f"positive {spans[0]}s, benign {spans[1]}s",
            )
        if tid in {"REP-007", "REP-030"}:
            successes = {(e.src, e.duser): e.eventtime for e in negative if e.action == "tunnel-up"}
            failures = [e for e in negative if e.action == "ssl-login-fail"]
            corrected = sum(successes.get((e.src, e.duser), -1) > e.eventtime for e in failures)
            positive_failures = sum(e.action == "ssl-login-fail" for e in positive)
            return check(
                bool(successes)
                and corrected == len(failures)
                and positive_failures / len(positive) > len(failures) / len(negative),
                "lower benign failure rate with successful recovery",
                f"{corrected}/{len(failures)} benign failures followed by success",
            )
        if tid == "REP-053":
            low, high = params["amplification"]

            def within(group: list[EventRecord], lo: float, hi: float) -> bool:
                return all(
                    e.out_bytes
                    and e.in_bytes
                    and lo - 0.02 <= e.in_bytes / e.out_bytes <= hi + 0.02
                    for e in group
                )

            return check(
                within(positive, low, high) and within(negative, 0.8, 1.25),
                "preset amplification and symmetric benign replies",
                f"{len(positive)} positive and {len(negative)} benign ratios",
            )
    return ValidationCheck(
        id="control-separated",
        status="not_run",
        expected=", ".join(contract.negative_control.separable_by),
        observed="discriminator unmeasured",
        detail="Missing stream or no runtime test for the declared discriminator.",
    )


# Checks whose failure means expected telemetry is ABSENT. Every other failed
# check means the telemetry is present but a declared property of it is not met.
_ABSENCE_CHECKS = frozenset({"positive-events", "event-families", "negative-control"})


def _plan_verdict(checks: Sequence[ValidationCheck]) -> Verdict:
    failed = {check.id for check in checks if check.status == "fail"}
    if not failed:
        return Verdict.PASS
    if failed & _ABSENCE_CHECKS:
        return Verdict.FAIL_NO_EVENTS
    return Verdict.FAIL_CONTRACT


def evaluate_plan(
    contract: ValidationContract,
    plan: ScenarioPlan,
    *,
    seed: int,
    run_id: str | None = None,
    entities: EntityModel | None = None,
) -> ValidationResult:
    """Evaluate one generated plan without reading files, sockets, or clocks."""

    positive = [event for event in plan.events if event.control == "positive"]
    negative = [event for event in plan.events if event.control == "negative"]
    times = [event.eventtime for event in plan.events]
    backward = sum(1 for earlier, later in zip(times, times[1:], strict=False) if later < earlier)
    checks: list[ValidationCheck] = [
        _check(
            "positive-events",
            bool(positive),
            "at least one positive-control event",
            f"{len(positive)} events",
            "A plan with no positive stream cannot exercise the declared behavior.",
        ),
        _check(
            "not-truncated",
            not plan.truncated,
            "complete preset plan",
            "truncated" if plan.truncated else "complete",
            "Silent preset truncation would change the contract under evaluation.",
        ),
        _check(
            "event-order",
            backward == 0,
            "event times non-decreasing in plan order",
            "ordered" if backward == 0 else f"{backward} backward step(s)",
            "A plan is emitted in list order. A backward step writes a non-monotonic log "
            "and, under plan pacing, sends the later records late.",
        ),
    ]
    observed_families = sorted({f"{event.log_type}:{event.subtype}" for event in positive})
    expected_families = sorted(contract.expected_event_families)
    checks.append(
        _check(
            "event-families",
            observed_families == expected_families,
            ", ".join(expected_families),
            ", ".join(observed_families),
            "Every declared logical event family must appear in the positive plan.",
        )
    )
    signal_fields = contract.signal_fields.held + contract.signal_fields.varied
    missing_fields = [
        field
        for field in signal_fields
        if not any(_value(event, field) is not None for event in positive)
    ]
    checks.append(
        _check(
            "signal-fields",
            not missing_fields,
            "all contract signal fields present",
            "none missing" if not missing_fields else f"missing {', '.join(missing_fields)}",
            "A signal field must be observable in at least one positive event.",
        )
    )
    negative_status = "not_run"
    if contract.negative_control.mode == "standalone":
        checks.append(
            _check(
                "negative-control",
                bool(negative),
                "standalone negative-control events",
                f"{len(negative)} events",
                contract.negative_control.reason,
            )
        )
        negative_status = "pass" if negative else "fail_no_events"
    else:
        checks.append(
            ValidationCheck(
                id="negative-control",
                status="not_run",
                expected=contract.negative_control.mode,
                observed="no standalone stream",
                detail=contract.negative_control.reason,
            )
        )
    if contract.technique_id == "REP-008":
        cutoff = plan.anchor_epoch + 3600
        history_counts = Counter(e.dst for e in positive if e.eventtime < cutoff)
        contacts = [e.dst for e in positive if e.eventtime >= cutoff]
        checks.append(
            _check(
                "destination-history",
                all(e.src and e.dst for e in positive)
                and len({e.src for e in positive}) == 1
                and len(history_counts) == 5
                and set(history_counts.values()) == {plan.effective_params["baseline_days"]}
                and len(set(contacts)) == len(contacts) == plan.effective_params["novel_dst"]
                and history_counts.keys().isdisjoint(contacts),
                "one host, five repeated peers then first contacts",
                f"{len(history_counts)} historical, {len(set(contacts)-history_counts.keys())} new",
                "The first hour holds compressed destination history.",
            )
        )
    if contract.technique_id == "REP-017":
        switch = plan.anchor_epoch + plan.effective_params["switch_at_min"] * 60
        dns = [e for e in positive if e.subtype == "dns-query"]
        https = [e for e in positive if e.subtype == "forward"]
        checks.append(
            _check(
                "resolver-switch",
                bool(dns)
                and len(dns) + len(https) == len(positive)
                and len({e.src for e in positive}) == 1
                and all(e.src and e.dst for e in positive)
                and all(e.dpt == 53 and plan.anchor_epoch <= e.eventtime < switch for e in dns)
                and len({e.dst for e in dns}) == 1
                and len(https) == plan.effective_params["doh_sessions"]
                and len({e.dst for e in https}) == plan.effective_params["resolvers"]
                and all(
                    e.dpt == 443
                    and e.action == "accept"
                    and switch
                    <= e.eventtime
                    < plan.anchor_epoch + plan.effective_params["baseline_min"] * 60
                    for e in https
                ),
                "DNS stops before HTTPS starts on the same host",
                f"{len(dns)} DNS queries, {len(https)} flows, switch epoch {switch}",
                "The sequence alone cannot identify encrypted content.",
            )
        )
    if contract.technique_id == "REP-020":
        n = int(plan.effective_params["baseline_domains"])
        count = int(plan.effective_params["novel_domains"])
        end = plan.anchor_epoch + plan.effective_params["window_min"] * 60
        pause = min(300, plan.effective_params["window_min"] * 20)
        history = {e.extra.get("qname") for e in positive[:n]}
        evaluation = positive[n:]
        novel = {e.extra.get("qname") for e in evaluation} - history
        pairs = _groups(evaluation, ["src", "rt"])
        checks.append(
            _check(
                "first-contact",
                len(history) == n
                and all(e.src and e.extra.get("qname") for e in positive)
                and all(plan.anchor_epoch <= e.eventtime < end - 2 * pause for e in positive[:n])
                and all(end - pause <= e.eventtime < end for e in evaluation)
                and len(novel) == count
                and len(pairs) == count
                and all(
                    len(pair) == 2 and sum(e.extra.get("qname") in history for e in pair) == 1
                    for pair in pairs
                ),
                f"{count} novel FQDNs paired with known names by source and time",
                f"{len(novel)} new FQDNs in {len(pairs)} groups",
                "A time cutoff cannot distinguish the matched observations.",
            )
        )
    window = _window_check(contract, positive, plan.effective_params)
    if window:
        checks.append(window)
    axes = [
        _axis_check(axis, positive, negative, plan.effective_params)
        for axis in contract.measurable_axes
    ]
    checks.extend(axes)
    separation: DimensionStatus = "not_run"
    if contract.negative_control.mode == "standalone":
        comparison = _separation(contract, positive, negative, plan, axes)
        checks.append(comparison)
        # Replace only the unmeasured fallback. Identical streams already failed
        # the common comparison and cannot gain credit from a role assignment.
        if (
            comparison.status == "not_run"
            and entities is not None
            and positive
            and negative
            and contextual(contract.technique_id)
        ):
            comparison = compare_context(plan, positive, negative, entities)
            checks[-1] = comparison
        if comparison.status != "not_run":
            separation = "pass" if comparison.status == "pass" else "fail_contract"
    verdict = _plan_verdict(checks)
    plan_status: DimensionStatus = (
        "pass"
        if verdict == Verdict.PASS
        else "fail_no_events" if verdict == Verdict.FAIL_NO_EVENTS else "fail_contract"
    )
    return ValidationResult(
        technique_id=contract.technique_id,
        tier="plan",
        verdict=verdict,
        intensity=plan.intensity,
        seed=seed,
        run_id=run_id,
        expected_events=len(plan.events),
        observed_events=len(plan.events),
        dimensions={
            "plan": plan_status,
            "delivery": "not_run",
            "detection": "not_run",
            "control_present": negative_status,
            "control_separated": separation,
            "negative_control": negative_status if negative_status != "pass" else separation,
        },
        checks=checks,
        proves=PLAN_PROVES if verdict == Verdict.PASS else "The plan failed validation.",
        does_not_prove=PLAN_LIMIT,
        limitations=contract.limitations,
    )


def evaluate_ingest(plan_result: ValidationResult, receipt: Receipt) -> ValidationResult:
    """Decide delivery independently of the plan and of any detector."""

    expected = plan_result.expected_events
    observed = receipt.observed
    missing = expected - receipt.matched
    delivery = [
        _check(
            "ingest-count",
            observed == expected and receipt.run_id == plan_result.run_id,
            f"{expected} records",
            f"{observed} records",
            "Run identity and received record count must match the plan.",
        ),
        _check(
            "ingest-payloads",
            missing == receipt.duplicates == receipt.unexpected == 0,
            "each rendered CEF payload received exactly as often as sent",
            f"matched={receipt.matched}, missing={missing}, duplicates={receipt.duplicates}, "
            f"unexpected={receipt.unexpected}, reordered={receipt.reordered}",
            "Reordering is informational. Extra copies cannot replace missing payloads.",
        ),
        _check(
            "ingest-fields",
            receipt.invalid == 0 and receipt.unexpected == 0 and receipt.matched > 0,
            "valid timestamp and mapped signal fields for identified payloads",
            f"checked={receipt.matched}, unidentified={receipt.unexpected}, "
            f"invalid={receipt.invalid} "
            + ", ".join(f"{key}={count}" for key, count in sorted(receipt.errors.items())),
            "Field requirements are specific to the matched event family and profile.",
        ),
    ]
    checks = [*plan_result.checks, *delivery]
    delivery_failed = any(check.status == "fail" for check in delivery)
    verdict: Verdict
    if plan_result.verdict != Verdict.PASS:
        # A plan that already failed keeps its own named failure; delivery of a
        # wrong plan proves nothing more about it.
        verdict = plan_result.verdict
    elif delivery_failed:
        verdict = Verdict.FAIL_NO_EVENTS
    else:
        verdict = Verdict.PASS
    dimensions = dict(plan_result.dimensions)
    dimensions["delivery"] = "fail_no_events" if delivery_failed else "pass"
    return plan_result.model_copy(
        update={
            "tier": "ingest",
            "verdict": verdict,
            "observed_events": observed,
            "dimensions": dimensions,
            "checks": checks,
            "proves": (
                "Complete delivery and parseability were not established."
                if delivery_failed
                else INGEST_PROVES
            ),
            "does_not_prove": INGEST_LIMIT,
        }
    )


def evaluate_detection(
    ingest_result: ValidationResult, alerts: Sequence[Alert], *, scope: DetectionScope | None = None
) -> ValidationResult:
    """Evaluate a complete, scoped fixture only. No CLI or web adapter is enabled."""

    dimensions = dict(ingest_result.dimensions)
    dimensions["detection"] = "inconclusive"
    result = ingest_result.model_copy(
        update={
            "tier": "detect",
            "verdict": Verdict.INCONCLUSIVE,
            "dimensions": dimensions,
            "proves": "No complete, correlated detection observation was established.",
            "does_not_prove": "This observation cannot establish rule performance elsewhere.",
        }
    )
    if ingest_result.verdict != Verdict.PASS:
        dimensions["detection"] = "not_run"
        return result.model_copy(update={"verdict": ingest_result.verdict})
    if (
        ingest_result.tier != "ingest"
        or dimensions.get("delivery") != "pass"
        or dimensions.get("plan") != "pass"
        or scope is None
        or scope.run_id != ingest_result.run_id
        or not scope.complete
        or scope.observed_through < scope.window[1]
    ):
        return result

    def correlated(alert: Alert) -> bool:
        return (
            alert.source == scope.source
            and alert.run_id == scope.run_id
            and alert.rule_id == scope.rule_id
            and alert.rule_version == scope.rule_version
            and alert.eventtime is not None
            and scope.window[0] <= alert.eventtime <= scope.window[1]
        )

    relevant = [alert for alert in alerts if correlated(alert)]
    if alerts and not relevant:
        return result  # Stale or unrelated export, not a completed empty query.
    positive = [a for a in relevant if scope.positive.items() <= a.fields.items()]
    benign = [a for a in relevant if scope.benign.items() <= a.fields.items()]
    if len(positive) + len(benign) != len(relevant):
        return result
    verdict = (
        Verdict.FAIL_CONTRACT if benign else Verdict.PASS if positive else Verdict.FAIL_NO_ALERT
    )
    dimensions["detection"] = "fail_contract" if benign else "pass" if positive else "fail_no_alert"
    return result.model_copy(
        update={
            "verdict": verdict,
            "checks": [
                *ingest_result.checks,
                _check(
                    "detection-alert",
                    bool(positive),
                    "at least one positive match",
                    str(len(positive)),
                    f"{scope.source} {scope.rule_id} {scope.rule_version}",
                ),
                _check(
                    "benign-alert",
                    not benign,
                    "no benign match",
                    str(len(benign)),
                    "A matching benign alert fails specificity.",
                ),
            ],
            "proves": f"Completed fixture window with {len(positive)} positive and "
            f"{len(benign)} benign matches.",
        }
    )
