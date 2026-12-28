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
"""Compare line evidence from two revisions of a synthetic scenario correlation rule."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import Counter
from pathlib import Path
from typing import Annotated, Any, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.composer import ComposedPlan, compose
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from tools import scenario_check
from tools.evidence_json import load_evidence
from tools.review_inputs import Once, export_age
from tools.scenario_check import Name


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    alert_id: Name
    fired_at: int
    lines: list[Annotated[int, Field(gt=0)]] = Field(min_length=1)


class Revision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    rule: Name
    rule_revision: Name
    parsed_sha256: str
    observed_from: int = Field(ge=0)
    observed_through: int
    complete: bool
    alerts: list[Alert]


def _plan(scenario: str, seed: int) -> ComposedPlan:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    orch = Orchestrator(catalog, Settings())
    plan = compose(
        load_scenario_catalog(SCENARIO_CATALOG, catalog).by_id(scenario),
        catalog.by_id,
        orch.engine,
        seed,
        DEFAULT_ANCHOR_EPOCH,
        orch.entities,
        controls="both",
        track_stages=True,
    )
    if any(s.truncated or not s.event_count or not s.negative_count for s in plan.stages):
        raise ValueError("incomplete control coverage")
    return plan


def _streams(plan: ComposedPlan) -> tuple[list[list[int]], dict[str, list[int]]]:
    if plan.stage_indices is None:
        raise ValueError("stage membership required")
    positive: list[list[int]] = [[] for s in plan.stages]
    negative: dict[str, list[int]] = {s.technique_id: [] for s in plan.stages}
    for n, (index, event) in enumerate(zip(plan.stage_indices, plan.events, strict=True), 1):
        if event.control == "positive":
            positive[index].append(n)
        else:
            negative[plan.stages[index].technique_id].append(n)
    if plan.scenario_id == "SCEN-004":
        # Three historical buckets precede the 60 current transfers in this preset.
        positive[1] = positive[1][-60:]
    return positive, negative


Support = Counter[tuple[int, str, str]]
Groups = Counter[tuple[tuple[int, ...], tuple[int, ...]]]


def _score(
    plan: ComposedPlan, revision: Revision, digest: str
) -> tuple[dict[str, Any], Support, Groups]:
    if not (
        revision.complete
        and revision.parsed_sha256 == digest
        and revision.observed_from <= plan.events[0].eventtime
        and revision.observed_through >= plan.events[-1].eventtime
    ):
        raise ValueError("incomplete observation")
    positive, negative = _streams(plan)
    stage_by_line = {n: tid for tid, rows in negative.items() for n in rows}
    support: Support = Counter()
    groups: Groups = Counter()
    false_by_stage = dict.fromkeys(negative, 0)
    chain = false = mixed = partial = 0
    first_chain_at = None
    ids = set()
    for alert in revision.alerts:
        lines = set(alert.lines)
        if (
            alert.alert_id in ids
            or len(lines) != len(alert.lines)
            or max(lines) > len(plan.events)
            or alert.fired_at > revision.observed_through
            or any(plan.events[n - 1].eventtime > alert.fired_at for n in lines)
        ):
            raise ValueError("invalid attribution")
        ids.add(alert.alert_id)
        benign = [n for n in lines if n in stage_by_line]
        if benign:
            is_mixed = len(benign) != len(lines)
            kind = "mixed" if is_mixed else "false_alerts"
            support.update((n, stage_by_line[n], kind) for n in benign)
            # Preserve which records were cited together, independent of alert IDs and order.
            groups[tuple(sorted(benign)), tuple(sorted(lines.difference(benign)))] += 1
            if is_mixed:
                mixed += 1
            else:
                false += 1
                for tid in {stage_by_line[n] for n in benign}:
                    false_by_stage[tid] += 1
        elif all(not lines.isdisjoint(group) for group in positive) and (
            plan.scenario_id != "SCEN-005" or lines.issuperset(positive[1])
        ):
            chain += 1
            if first_chain_at is None or alert.fired_at < first_chain_at:
                first_chain_at = alert.fired_at
        else:
            partial += 1
    metrics = dict(
        chain_alerts=chain,
        first_chain_at=first_chain_at,
        missed=not chain,
        repeats=max(0, chain - 1),
        false_alerts=false,
        false_by_stage=false_by_stage,
        mixed=mixed,
        partial=partial,
        clean=chain == 1 and not (false or mixed or partial),
    )
    return metrics, support, groups


def _ready_at(plan: ComposedPlan) -> int:
    """Earliest possible complete support, independent of which rows a rule cites."""
    positive, _ = _streams(plan)
    if not all(positive):
        raise ValueError("missing stage support")
    # SCEN-005 needs every login leg. Other stages need one positive
    # observation each. _streams already excludes SCEN-004 history.
    required = [lines[0] for lines in positive]
    if plan.scenario_id == "SCEN-005":
        required[1] = positive[1][-1]
    return max(plan.events[line - 1].eventtime for line in required)


class RevisionPair(NamedTuple):
    baseline: Revision
    candidate: Revision
    export_sha256: dict[str, str]


def read_pair(paths: list[Path]) -> RevisionPair:
    """Bind revision identity, attribution and digests to one read of each file."""
    raw = [p.read_bytes() for p in paths]
    a, b = [Revision.model_validate(load_evidence(r)) for r in raw]
    if (
        a.rule != b.rule
        or a.rule_revision == b.rule_revision
        or (a.observed_from, a.observed_through) != (b.observed_from, b.observed_through)
    ):
        raise ValueError("incompatible revisions")
    return RevisionPair(
        a,
        b,
        {
            key: hashlib.sha256(data).hexdigest()
            for key, data in zip(("baseline", "candidate"), raw, strict=True)
        },
    )


def _compare(
    plan: ComposedPlan,
    digest: str,
    paths: list[Path],
    strict: bool,
    max_delay: int | None = None,
    *,
    max_delay_increase: int | None = None,
    no_new_benign_hits: bool = False,
    no_new_benign_groups: bool = False,
) -> dict[str, Any]:
    return compare_pair(
        plan,
        digest,
        read_pair(paths),
        strict,
        max_delay,
        max_delay_increase=max_delay_increase,
        no_new_benign_hits=no_new_benign_hits,
        no_new_benign_groups=no_new_benign_groups,
    )


def compare_pair(
    plan: ComposedPlan,
    digest: str,
    pair: RevisionPair,
    strict: bool,
    max_delay: int | None = None,
    *,
    max_delay_increase: int | None = None,
    no_new_benign_hits: bool = False,
    no_new_benign_groups: bool = False,
) -> dict[str, Any]:
    a, b = pair.baseline, pair.candidate
    before, old_support, old_groups = _score(plan, a, digest)
    after, new_support, new_groups = _score(plan, b, digest)
    # Matching on the original input line avoids relying on unstable alert IDs.
    benign_support = []
    for key in sorted(old_support.keys() | new_support.keys()):
        line, stage, kind = key
        benign_support.append(
            dict(
                line=line,
                stage=stage,
                kind=kind,
                baseline=old_support[key],
                candidate=new_support[key],
                delta=new_support[key] - old_support[key],
            )
        )
    benign_groups = [
        dict(
            kind="mixed" if key[1] else "false_alerts",
            benign_lines=list(key[0]),
            other_lines=list(key[1]),
            baseline=old_groups[key],
            candidate=new_groups[key],
            delta=new_groups[key] - old_groups[key],
        )
        for key in sorted(old_groups.keys() | new_groups.keys())
        if old_groups[key] != new_groups[key]
    ]
    ready = _ready_at(plan)
    if max_delay is not None and (max_delay < 0 or a.observed_through < ready + max_delay):
        raise ValueError("invalid delay or incomplete observation window")
    for score in (before, after):
        first = score["first_chain_at"]
        score["delay_seconds"] = None if first is None else first - ready
    old, new = before["delay_seconds"], after["delay_seconds"]
    regressions = [
        k for k in ("missed", "repeats", "mixed", "partial", "false_alerts") if after[k] > before[k]
    ]
    regressions.extend(
        f"false_alerts/{tid}"
        for tid, count in after["false_by_stage"].items()
        if count > before["false_by_stage"][tid]
    )
    if max_delay is not None and (new is None or new > max_delay):
        regressions.append("max_delay_seconds")
    if no_new_benign_hits and any(new_support[key] > old_support[key] for key in new_support):
        regressions.append("new_benign_hits")
    if no_new_benign_groups and new_groups - old_groups:
        regressions.append("new_benign_groups")
    if strict and not after["clean"]:
        regressions.append("require_clean")
    delay_delta = None if old is None or new is None else new - old
    increase_check = None
    if max_delay_increase is not None:
        if type(max_delay_increase) is not int or max_delay_increase < 0:
            raise ValueError("expected a nonnegative delay increase")
        increase = None if delay_delta is None else max(0, delay_delta)
        increase_check = dict(
            maximum=max_delay_increase,
            observed=increase,
            passed=None if increase is None else increase <= max_delay_increase,
        )
        if increase is not None and increase > max_delay_increase:
            regressions.append("max_delay_increase")
    result: dict[str, Any] = dict(
        benign_support=benign_support,
        benign_groups=benign_groups,
        no_new_benign_groups=no_new_benign_groups,
        no_new_benign_hits=no_new_benign_hits,
        chain_ready_at=ready,
        max_delay_seconds=max_delay,
        delay_delta_seconds=delay_delta,
        baseline=before,
        candidate=after,
        regressions=regressions,
        observed_from=a.observed_from,
        observed_through=a.observed_through,
        export_sha256=pair.export_sha256,
        verdict="regression" if regressions else "no_regression",
    )
    if increase_check is not None:
        result["delay_increase_check"] = increase_check
        if delay_delta is None and not regressions:
            result["verdict"] = "inconclusive"
    return result


def _exercise(root: Path, plan: ComposedPlan, digest: str) -> dict[str, Any]:
    """Deliberately fabricate support lists to test attribution, never measure a rule."""
    positive, negative = _streams(plan)
    support = [group[-1] for group in positive]
    if plan.scenario_id == "SCEN-005":
        support = [support[0], *positive[1], support[-1]]
    foil = [next(iter(negative.values()))[0]]

    def write(name: str, groups: list[list[int]]) -> Path:
        end = plan.events[-1].eventtime
        export = Revision(
            rule="scorer exercise",
            rule_revision=name,
            parsed_sha256=digest,
            observed_from=plan.events[0].eventtime,
            observed_through=end,
            complete=name != "incomplete",
            alerts=[
                Alert(alert_id=str(i), fired_at=end, lines=lines) for i, lines in enumerate(groups)
            ],
        )
        path = root / f"{name}.json"
        with path.open("x", encoding="utf-8") as out:
            out.write(export.model_dump_json(indent=2) + "\n")
        return path

    baseline = write("baseline", [support])
    cases = {}
    passed = True
    for name, groups, expected, metric in (
        ("unchanged", [support], "no_regression", "chain_alerts"),
        ("missed", [], "regression", "missed"),
        ("noisy", [support, foil], "regression", "false_alerts"),
        ("mixed", [support + foil], "regression", "mixed"),
        ("partial", [support[:-1]], "regression", "partial"),
        ("incomplete", [support], "inconclusive", None),
    ):
        candidate = write(name, groups)
        try:
            result = _compare(plan, digest, [baseline, candidate], False)
        except ValueError:
            if name != "incomplete":
                raise
            result = dict(verdict="inconclusive")
        cases[name] = result["verdict"]
        passed &= cases[name] == expected and (metric is None or result["candidate"][metric] == 1)
        with (root / f"{name}.comparison.json").open("x", encoding="utf-8") as out:
            out.write(json.dumps(result, indent=2) + "\n")
    return dict(verdict="pass" if passed else "fail", cases=cases)


def _age(args: argparse.Namespace, now: int) -> dict[str, Any] | None:
    """Date the three saved inputs independently of the synthetic scenario clock."""
    if getattr(args, "repeated", False):
        raise ValueError("repeated option")
    if args.max_days is None and args.observed_at is None:
        return None
    if (
        not args.compare
        or not args.parsed
        or not args.observed_at
        or not args.max_days
        or args.max_days < 1
    ):
        raise ValueError("provide a parsed comparison, three observation times and a positive age")
    return observation_age(args.observed_at, args.max_days, now)


def observation_age(stamps: list[int], days: int, now: int) -> dict[str, Any]:
    """Check a parsed export and two evaluations of it against a shared clock."""
    parsed, baseline, candidate = stamps
    if days < 1 or not 0 < parsed <= min(baseline, candidate) or max(baseline, candidate) > now:
        raise ValueError("invalid observation times")
    inputs = {
        name: export_age(stamp, now, days)
        for name, stamp in zip(("parsed", "baseline", "candidate"), stamps, strict=True)
    }
    expiry = min(record["expires_at"] for record in inputs.values())
    return dict(
        inputs=inputs,
        as_of=now,
        max_days=days,
        expires_at=expiry,
        status="stale" if now >= expiry else "current",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--scenario", choices=("SCEN-004", "SCEN-005"), required=True)
    cli.add_argument("--vendor", choices=VENDORS, default="fortigate")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument("--parsed", action=Once, type=Path)
    cli.add_argument("--max-days", type=int, action=Once, help="Maximum age of all three inputs")
    cli.add_argument(
        "--observed-at",
        type=int,
        nargs=3,
        action=Once,
        metavar=("PARSED", "BASELINE", "CANDIDATE"),
        help="Unix seconds for parser output and both rule observations. Requires --max-days",
    )
    cli.add_argument("--require-clean", action="store_true")
    cli.add_argument(
        "--no-new-benign-hits",
        action="store_true",
        help="Block any increase in false or mixed alerts citing a particular benign row",
    )
    cli.add_argument(
        "--no-new-benign-groups",
        action="store_true",
        help="Block a new or repeated combination of cited lines that includes a benign row",
    )
    cli.add_argument(
        "--max-delay-increase",
        type=int,
        action=Once,
        help="Maximum increase in first complete alert delay in synthetic seconds",
    )
    cli.add_argument(
        "--max-delay-seconds",
        type=int,
        action="append",
        help="Require the first complete candidate alert within this many synthetic seconds",
    )
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--compare", action=Once, type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE")
    )
    mode.add_argument("--exercise", type=Path, help="new directory for synthetic examples")
    args = cli.parse_args()
    try:
        age = _age(args, int(time.time()))
        if args.max_delay_increase is not None and (args.exercise or args.max_delay_increase < 0):
            raise ValueError("a nonnegative delay increase requires a comparison")
        limits = args.max_delay_seconds or []
        if len(limits) > 1 or (limits and limits[0] < 0):
            raise ValueError("one nonnegative delay required")
        if args.exercise and (
            args.parsed
            or args.require_clean
            or args.no_new_benign_hits
            or args.no_new_benign_groups
            or limits
        ):
            raise ValueError("exercise scope")
        report = scenario_check.check(
            args.vendor, args.seed, args.exercise, args.parsed, args.scenario
        )
        plan = _plan(args.scenario, args.seed)
        if report["verdict"] != "pass" or plan_digest(plan.events) != report["plan_sha256"]:
            raise ValueError("invalid reference or parser")
        digest = report["export_sha256"]
        result = (
            _exercise(args.exercise, plan, digest)
            if args.exercise
            else _compare(
                plan,
                digest,
                args.compare,
                args.require_clean,
                limits[0] if limits else None,
                max_delay_increase=args.max_delay_increase,
                no_new_benign_hits=args.no_new_benign_hits,
                no_new_benign_groups=args.no_new_benign_groups,
            )
        )
        if age is not None:
            result.update(age=age, measured_verdict=result["verdict"])
            if age["status"] == "stale" and result["verdict"] == "no_regression":
                result["verdict"] = "inconclusive"
        result.update(
            schema="replicant-scenario-alerts-1",
            scenario=args.scenario,
            vendor=args.vendor,
            seed=args.seed,
            parsed_sha256=digest,
            plan_sha256=report["plan_sha256"],
            telemetry_sha256=report["telemetry_sha256"],
            mode="exercise" if args.exercise else "comparison",
        )
    except (KeyError, ValueError, OSError, OverflowError, RecursionError, TypeError):
        result = dict(
            verdict="inconclusive",
            reason="Check parsed rows, observation times, limits, query bounds and revisions.",
        )
    print(json.dumps(dict(result, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "no_regression": 0, "regression": 1, "fail": 1, "inconclusive": 2}[
        result["verdict"]
    ]


if __name__ == "__main__":
    raise SystemExit(main())
