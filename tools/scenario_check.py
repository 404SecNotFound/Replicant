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
"""Check catalog scenario joins in normalized offline parser output."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import EventRecord, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest, plan_digest
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.composer import ComposedPlan, compose
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from replicant.validation.sources import file as parser
from tools.evidence_json import load_evidence
from tools.parser_faults import Faults as Faults
from tools.parser_faults import compare_faults
from tools.review_inputs import Once, observation_window
from tools.scenario_joins import PRESETS
from tools.scenario_joins import Inconclusive as Inconclusive
from tools.scenario_joins import groups as chain_groups

SCENARIOS = (*PRESETS, "SCEN-004", "SCEN-005")
VPN_OUTCOMES = {
    "fortigate": {"ssl-login-fail": "failure", "tunnel-up": "success"},
    "paloalto": {"deny": "failure", "allow": "success"},
    "checkpoint": {"Reject": "failure", "Accept": "success"},
}

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
FIELDS = ("eventtime", "src", "dst", "dpt", "duser", "tunnelip")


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


def _groups(plan: ComposedPlan) -> dict[str, set[int]]:
    """Establish the expected joins before using source line numbers as the answer key."""
    if [s.technique_id for s in plan.stages] != ["REP-046", "REP-018", "REP-052"] or any(
        s.truncated or not s.event_count or s.intensity != "medium" for s in plan.stages
    ):
        raise Inconclusive("unexpected SCEN-005 stages")
    vpn, path, shares = plan.stages
    positive = [i for i, e in enumerate(plan.events, 1) if e.control == "positive"]
    benign = {i for i, e in enumerate(plan.events, 1) if e.control == "negative"}
    # Only positive stage counts are meaningful. Their intervals must be disjoint.
    first = vpn.event_count
    last = first + path.event_count
    before, chain, after = positive[:first], positive[first:last], positive[last:]

    def event(line: int) -> EventRecord:
        return plan.events[line - 1]

    if not (
        len(after) == shares.event_count
        and len(benign) == plan.negative_count > 0
        and len(path.path) >= 3
        and len(chain) == 1 + 2 * (len(path.path) - 1)
        and event(before[-1]).eventtime < event(chain[0]).eventtime
        and event(chain[-1]).eventtime < event(after[0]).eventtime
        and all(event(i).extra.get("tunnelip") == path.path[0] for i in [*before, chain[0]])
        and all(event(i).src == path.path[-1] and event(i).dpt == 445 for i in after)
    ):
        raise Inconclusive("broken reference handoff or missing controls")
    for hop, line in enumerate(chain[2::2]):
        login, flow = event(chain[1 + hop * 2]), event(line)
        if not (
            login.action == "login"
            and login.duser
            and event(chain[hop * 2]).eventtime < login.eventtime < flow.eventtime
            and login.src == flow.src == path.path[hop]
            and flow.dst == path.path[hop + 1]
        ):
            raise Inconclusive("broken reference login path")
    return {
        "vpn_to_path": set(before + chain[:3]),
        "login_path": set(chain),
        "path_to_shares": {chain[-1], *after},
        "benign": benign,
    }


def _staging_groups(plan: ComposedPlan) -> dict[str, set[int]]:
    """Check the reference before comparing every parsed row, including both foils."""
    if [(s.technique_id, s.intensity) for s in plan.stages] != [
        ("REP-054", "medium"),
        ("REP-005", "high"),
    ] or any(s.truncated for s in plan.stages):
        raise Inconclusive("unexpected SCEN-004 stages")
    staging, bulk = plan.stages
    pushes: set[int] = set()
    backup: set[int] = set()
    egress: set[int] = set()
    routine: set[int] = set()
    for line, event in enumerate(plan.events, 1):
        if not (
            event.log_type == "traffic"
            and event.subtype == "forward"
            and event.src
            and event.dst
            and event.proto == 6
            and event.dpt in (445, 443, 21, 22)
            and event.action == "accept"
            and event.out_bytes
            and event.out_bytes > 0
        ):
            raise Inconclusive("unexpected staging or egress record")
        if event.dpt == 445:
            (pushes if event.control == "positive" else backup).add(line)
        else:
            (egress if event.control == "positive" else routine).add(line)

    def events(group: set[int]) -> list[EventRecord]:
        return sorted((plan.events[i - 1] for i in group), key=lambda e: e.eventtime)

    def current(rows: list[EventRecord]) -> list[tuple[Any, ...]]:
        return [(e.eventtime, e.dst, e.dpt, e.out_bytes) for e in rows[-60:]]

    fanin, backups, transfers, controls = map(events, (pushes, backup, egress, routine))
    # Only the positive staging host can be a later source. The two
    # egress hosts have matched current windows and different histories.
    if not (
        len(fanin) == staging.event_count
        and len(backups) + len(controls) == plan.negative_count
        and len(transfers) == len(controls) == bulk.event_count == 240
        and len({e.src for e in fanin}) >= 15
        and len({e.src for e in backups}) >= 15
        and {e.dst for e in fanin} == {e.src for e in transfers} == {plan.victim}
        and len({e.dst for e in backups}) == len({e.src for e in controls}) == 1
        and len({plan.victim, backups[0].dst, controls[0].src}) == 3
        and max(fanin[-1].eventtime, backups[-1].eventtime)
        < min(transfers[0].eventtime, controls[0].eventtime)
        and current(transfers) == current(controls)
        and sum(e.out_bytes or 0 for e in transfers[:180])
        < sum(e.out_bytes or 0 for e in controls[:180])
    ):
        raise Inconclusive("broken staging handoff or incomplete controls")
    return {"staging_to_egress": pushes | egress, "backup": backup, "routine_egress": routine}


def _local(
    orch: Orchestrator, lines: list[str], digest: str, fields_to_check: tuple[str, ...]
) -> Export:
    # Parse only the CEF. Do not use plan stages, control labels or expected field values.
    key = orch.profile.detection_field_name("FTNTFGTtunnelip", log_type="event", subtype="vpn")
    dns_key = orch.profile.detection_field_name("FTNTFGTqname", log_type="dns", subtype="dns-query")
    action_key = orch.profile.detection_field_name("act", log_type="event", subtype="vpn")
    rows = []
    for i, line in enumerate(lines, 1):
        record = parser.parse_cef_line(line)
        fields: dict[str, int | str | None] = {"eventtime": parser.event_epoch(record)}
        for name in ("src", "dst", "duser"):
            if name in record:
                fields[name] = record[name]
        if key and key in record:
            fields["tunnelip"] = record[key]
        if "qname" in fields_to_check and dns_key and dns_key in record:
            fields["qname"] = record[dns_key]
        if "vpn_outcome" in fields_to_check and "duser" in record and action_key:
            action = record.get(action_key, "")
            fields["vpn_outcome"] = VPN_OUTCOMES[orch.profile.name].get(action)
        for name, native in (("dpt", "dpt"), ("out_bytes", "out")):
            if name in fields_to_check and native in record:
                value = record[native]
                fields[name] = int(value) if value.isascii() and value.isdecimal() else value
        rows.append(Row(line=i, fields=fields))
    return Export(
        parser="replicant",
        parser_revision=file_digest(Path(parser.__file__)),
        telemetry_sha256=digest,
        complete=True,
        events=rows,
    )


def _compare(
    plan: ComposedPlan,
    rows: list[Row],
    groups: dict[str, set[int]],
    fields_to_check: tuple[str, ...],
    faults: Faults | None = None,
) -> dict[str, Any]:
    indexed: dict[int, list[Row]] = defaultdict(list)
    for row in rows:
        if row.line > len(plan.events) or row.fields.keys() - set(fields_to_check):
            raise Inconclusive("unknown source line or field")
        indexed[row.line].append(row)

    problems: dict[int, dict[str, Any]] = {}
    for number, event in enumerate(plan.events, 1):
        found = indexed[number]
        if len(found) != 1:
            if faults is not None:
                faults[number, "row"] = "duplicate" if found else "missing"
            problems[number] = dict(line=number, rows=len(found))
            continue
        changed = []
        for key in fields_to_check:
            expected = getattr(event, key, event.extra.get(key))
            if key == "vpn_outcome":
                expected = {"tunnel-up": "success", "ssl-login-fail": "failure"}.get(event.action)
            actual = found[0].fields.get(key)
            if actual == expected:
                continue
            changed.append(key)
            if faults is None:
                continue
            if expected is None:
                kind = "unexpected"
            elif actual is None or (isinstance(actual, str) and not actual.strip()):
                kind = "missing"
            elif type(actual) is not type(expected):
                kind = "type"
            else:
                kind = "changed"
            faults[number, key] = kind
        if changed:
            problems[number] = dict(line=number, fields=changed)
    checks = {}
    for name, group in groups.items():
        failed = len(group.intersection(problems))
        checks[name] = dict(checked=len(group), failed=failed, status="fail" if failed else "pass")
    return dict(
        verdict="fail" if problems else "pass",
        expected=len(plan.events),
        observed=len(rows),
        matched=len(plan.events) - len(problems),
        problems=list(problems.values()),
        checks=checks,
    )


def check(
    vendor: str,
    seed: int,
    prepare: Path | None,
    export: Path | None,
    scenario_id: str = "SCEN-005",
    *,
    faults: Faults | None = None,
    baseline: Path | None = None,
) -> dict[str, Any]:
    if baseline is not None and (prepare is not None or export is None or faults is not None):
        raise Inconclusive("comparison requires two parser exports")
    catalog = load_catalog(TECHNIQUE_CATALOG)
    orch = Orchestrator(catalog, Settings(vendor=vendor))
    scenario = load_scenario_catalog(SCENARIO_CATALOG, catalog).by_id(scenario_id)
    plan = compose(
        scenario,
        catalog.by_id,
        orch.engine,
        seed,
        DEFAULT_ANCHOR_EPOCH,
        orch.entities,
        controls="both",
        track_stages=scenario_id in PRESETS,
    )
    fields_to_check: tuple[str, ...]
    if scenario_id in PRESETS:
        groups = chain_groups(plan, catalog)
        field = {"SCEN-001": "out_bytes", "SCEN-002": "qname", "SCEN-003": "vpn_outcome"}[
            scenario_id
        ]
        fields_to_check = (*FIELDS, field)
    elif scenario_id == "SCEN-004":
        groups = _staging_groups(plan)
        fields_to_check = (*FIELDS, "out_bytes")
    elif scenario_id == "SCEN-005":
        groups = _groups(plan)
        fields_to_check = FIELDS
    else:
        raise Inconclusive("unsupported scenario")
    lines = [orch.render_line(e) for e in plan.events]
    hasher = hashlib.sha256()
    for line in lines:
        hasher.update((line + "\n").encode())
    digest = hasher.hexdigest()
    common = dict(
        scenario=plan.scenario_id,
        vendor=vendor,
        seed=seed,
        telemetry_sha256=digest,
        plan_sha256=plan_digest(plan.events),
        detection="not_run",
    )

    def score(parsed: Export, data: bytes, issues: Faults | None) -> dict[str, Any]:
        if not parsed.complete or parsed.telemetry_sha256 != digest:
            raise Inconclusive("incomplete export or different CEF input")
        return dict(
            parser=parsed.parser,
            parser_revision=parsed.parser_revision,
            export_sha256=hashlib.sha256(data).hexdigest(),
            **_compare(plan, parsed.events, groups, fields_to_check, issues),
        )

    def read(path: Path, issues: Faults | None) -> dict[str, Any]:
        # Release each full event array before reading the next SCEN-002 export.
        raw = path.read_bytes()
        return score(Export.model_validate(load_evidence(raw)), raw, issues)

    if prepare is not None:
        parsed = _local(orch, lines, digest, fields_to_check)
        data = (parsed.model_dump_json(indent=2) + "\n").encode()
        if prepare.exists():
            raise Inconclusive("choose a new directory for the fixture")
        prepare.mkdir(parents=True)
        with (prepare / "telemetry.cef").open("xb") as out:
            for line in lines:
                out.write((line + "\n").encode())
        (prepare / "local.json").write_bytes(data)
        return dict(common, source="local", **score(parsed, data, faults))
    if export is None:
        raise Inconclusive("provide a fixture directory or parser export")
    del lines
    if baseline is None:
        return dict(common, source="export", **read(export, faults))

    before: Faults = {}
    after: Faults = {}
    old = read(baseline, before)
    new = read(export, after)
    if old["parser"] != new["parser"] or old["parser_revision"] == new["parser_revision"]:
        raise Inconclusive("expected two distinct revisions of the same parser")
    changes = compare_faults(before, after)
    for entries in changes.values():
        for entry in entries:
            entry["checks"] = [name for name, members in groups.items() if entry["line"] in members]
    return dict(
        common,
        source="comparison",
        controls="both",
        delivery="not_run",
        baseline=old,
        candidate=new,
        changes=changes,
        regression=bool(changes["newly_broken"]),
        verdict=new["verdict"],
    )


def _age(args: argparse.Namespace, now: int) -> dict[str, Any] | None:
    """Date only saved observations. Never assign a time to a newly prepared fixture."""
    days, limit = args.max_days, args.max_skew_seconds
    if days is None and limit is None and not args.observed_at:
        return None
    if args.prepare or days is None:
        raise Inconclusive("use --max-days with saved parser exports")
    if limit is not None and not args.compare:
        raise Inconclusive("a skew limit requires a revision comparison")
    names = ("baseline", "candidate") if args.compare else ("export",)
    if len(args.observed_at) != len(names):
        raise Inconclusive("provide one observation time per export in file order")
    stamps = dict(zip(names, args.observed_at, strict=True))
    try:
        return observation_window(stamps, now, days, limit)
    except ValueError as exc:
        raise Inconclusive("check export dates, positive age and nonnegative skew") from exc


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--scenario", action=Once, choices=SCENARIOS, default="SCEN-005")
    cli.add_argument("--vendor", action=Once, choices=VENDORS, default="fortigate")
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument("--max-days", action=Once, type=int, help="Maximum age of each saved export")
    cli.add_argument(
        "--observed-at",
        action="append",
        default=[],
        type=int,
        help="Actual parser observation time in Unix seconds. Supply one per file with --max-days.",
    )
    cli.add_argument(
        "--max-skew-seconds",
        action=Once,
        type=int,
        help="Maximum time between observations with --compare and --max-days",
    )
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--prepare", action=Once, type=Path, help="new directory for CEF and local parser output"
    )
    mode.add_argument(
        "--export",
        action=Once,
        type=Path,
        help="complete parser output for the same vendor and seed",
    )
    mode.add_argument(
        "--compare",
        type=Path,
        nargs=2,
        action=Once,
        metavar=("BASELINE", "CANDIDATE"),
        help="compare two revisions of one parser on the same complete scenario input",
    )
    args = cli.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise Inconclusive("supply the scenario, vendor, seed, files and limits once")
        age = _age(args, int(time.time()))
        baseline, export = args.compare or (None, args.export)
        report = check(
            args.vendor, args.seed, args.prepare, export, args.scenario, baseline=baseline
        )
        if age is not None:
            report.update(age=age, measured_verdict=report["verdict"], delivery="not_run")
            if age["status"] != "current" and report["verdict"] == "pass":
                report["verdict"] = "inconclusive"
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, Inconclusive) else "invalid evidence, settings or path"
        report = dict(verdict="inconclusive", reason=reason, detection="not_run")
        if args.compare:
            report["delivery"] = "not_run"
    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
