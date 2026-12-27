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
"""Check local plan and receipt readiness, expiration and optional independent pilot evidence."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.attack_gaps import ACTIONS, NEXT_CHECK, _priority, write_check_suite
from tools.coverage_snapshot import DAY, expires_at, latest_run, snapshot
from tools.review_inputs import Once, evidence_inputs


def latest(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    """A later stale observation needs investigation before reusing an older pass."""
    if not rows:
        return dict(status="not_run")

    row = latest_run(rows, key)
    result = dict(run=row["run"], ended=row["ended"], status=row[key])
    if row["stale"]:
        result.update(status="stale", reasons=row["stale"])
        if row.get("reason"):
            result["reason"] = row["reason"]
    return result


def _kind(before: str, after: str, expiry: bool) -> str:
    if expiry:
        return "expiry"
    if before == "not_run":
        return "initial"
    if after == "stale":
        return "stale"
    if after.startswith("fail"):
        return "regression" if before in ("pass", "expiring") else "failure"
    if before == "expiring":
        return "renewal"
    return "warning" if before == "pass" else "recovery"


def _durations(since: int, now: int, opening: str, changes: list[dict[str, Any]]) -> dict[str, Any]:
    """Count elapsed seconds from the same transitions shown to the reviewer."""
    seconds = {"not_run": 0, "pass": 0, "expiring": 0, "failed": 0, "stale": 0}
    points = [(since, opening)] + [(c["at"], c["after"]) for c in changes]
    gap = longest = count = 0
    passing = ("pass", "expiring")
    for index, (start, status) in enumerate(points):
        end = points[index + 1][0] if index + 1 < len(points) else now
        elapsed = end - start
        seconds["failed" if status.startswith("fail") else status] += elapsed
        if status in passing:
            gap = 0
        else:
            # A change in the reason for a gap does not start a second gap.
            if not gap and elapsed:
                count += 1
            gap += elapsed
            longest = max(longest, gap)
    return dict(
        seconds=seconds,
        gap_seconds=seconds["not_run"] + seconds["failed"] + seconds["stale"],
        gap_count=count,
        longest_gap_seconds=longest,
        open_gap_since=None if points[-1][1] in passing else now - gap,
    )


def _history(
    groups: dict[str, list[dict[str, Any]]], now: int, days: int, max_days: int, warn_days: int
) -> dict[str, Any]:
    """Recompute local transitions from retained packs against the current checkout."""
    since = now - days * DAY
    opening: dict[str, dict[str, str]] = {}
    changes: list[dict[str, Any]] = []
    durations: dict[str, dict[str, Any]] = {}
    for technique, rows in sorted(groups.items()):
        opening[technique] = {}
        durations[technique] = {}
        for check, key in (("plan", "generated"), ("receipt", "received")):
            first_change = len(changes)
            # Only age can be reversed. Drift and invalidated artifacts stay stale.
            stream = [
                dict(r, stale=[s for s in r["stale"] if s != "age"])
                for r in rows
                if check == "plan" or r["tier"] == "ingest"
            ]
            stream.sort(key=lambda r: r["ended"])
            observations = [
                latest(list(tied), key) for _, tied in groupby(stream, key=lambda r: r["ended"])
            ]
            state = "not_run"
            opening[technique][check] = state
            for index, obs in enumerate(observations):
                at = obs["ended"]
                # A replacement at the exact deadline supersedes that deadline.
                stop = (
                    observations[index + 1]["ended"] if index + 1 < len(observations) else now + 1
                )
                expires = expires_at(at, max_days)
                events = [(at, obs["status"])]
                if obs["status"] == "pass" and warn_days:
                    warning = max(at, expires - warn_days * DAY)
                    if warning == at:
                        events.clear()
                    events.append((warning, "expiring"))
                if obs["status"] != "stale":
                    events.append((expires, "stale"))
                for when, status in events:
                    if when >= stop or status == state:
                        continue
                    if when < since:
                        opening[technique][check] = status
                    else:
                        changes.append(
                            dict(
                                at=when,
                                technique=technique,
                                check=check,
                                before=state,
                                after=status,
                                kind=_kind(state, status, when == expires),
                            )
                        )
                    state = status
            durations[technique][check] = _durations(
                since, now, opening[technique][check], changes[first_change:]
            )
    changes.sort(key=lambda c: (c["at"], c["technique"], c["check"]))
    return dict(
        since=since,
        opening=opening,
        changes=changes,
        totals=Counter(c["kind"] for c in changes),
        durations=durations,
    )


def _gap_check(durations: dict[str, Any], metric: str, maximum: int) -> dict[str, Any]:
    """Apply one limit per technique and check, even after a recovery."""
    violations = []
    observed = 0
    for technique, checks in durations.items():
        for check, duration in checks.items():
            value = duration[metric]
            observed = max(observed, value)
            if value > maximum:
                violations.append({"technique": technique, "check": check, metric: value})
    return dict(maximum=maximum, observed=observed, passed=not violations, violations=violations)


def scorecard(args: argparse.Namespace, now: int) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    ids = {t.id for t in catalog.techniques}
    selected = set(args.technique) or ids
    limits = (
        ("gap_check", "longest_gap_seconds", getattr(args, "max_gap_seconds", None)),
        ("total_gap_check", "gap_seconds", getattr(args, "max_total_gap_seconds", None)),
        ("gap_count_check", "gap_count", getattr(args, "max_gap_count", None)),
    )
    limit = getattr(args, "limit", None)
    destination = getattr(args, "write_suite", None)
    if (
        getattr(args, "repeated", False)
        or (getattr(args, "expiring_only", False) and (not destination or args.warn_days <= 0))
        or (limit is not None and (not destination or not 1 <= limit <= 500))
        or any(
            maximum is not None and (maximum < 0 or args.history_days is None)
            for _, _, maximum in limits
        )
        or args.warn_days < 0
        or (args.history_days is not None and not 1 <= args.history_days <= 90)
        or args.seed < 0
        or selected - ids
        or (args.pilot and "REP-001" not in selected)
    ):
        raise ValueError("invalid scope")
    if args.vendor == "all":
        if args.pilot or args.current_scope:
            raise ValueError("review the FortiGate pilot separately")
        return _matrix(args, now)
    data = snapshot(
        args.directory,
        args.vendor,
        now,
        args.max_days,
        args.pilot,
        args.current_scope,
        details=True,
        also_from=getattr(args, "also_from", ()),
        recheck_since=now - args.history_days * DAY if args.history_days else None,
    )
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    outside = 0
    for row in data["runs"]:
        if (
            row["technique"] not in selected
            or row["seed"] != args.seed
            or row["intensity"] != args.intensity
            or row["transport"] not in ("none", args.transport)
            or row["reason"] == "nonstandard validation settings"
        ):
            outside += 1
            continue
        groups[row["technique"]].append(row)

    deadlines: list[int] = []

    def date_measurement(measurement: dict[str, Any]) -> None:
        if "ended" not in measurement or measurement.get("status") == "stale":
            return
        # Coverage includes the final whole second of the age limit.
        expires = expires_at(measurement["ended"], args.max_days)
        measurement.update(expires_at=expires, expiring=expires <= now + args.warn_days * DAY)
        deadlines.append(expires)

    entries: list[dict[str, Any]] = []
    for technique in catalog.techniques:
        if technique.id not in selected:
            continue
        rows = groups[technique.id]
        plan = latest(rows, "generated")
        receipt = latest([r for r in rows if r["tier"] == "ingest"], "received")
        date_measurement(plan)
        date_measurement(receipt)
        status = _priority(plan["status"], receipt["status"])
        action = ACTIONS[status]
        if status == "current" and (plan["expiring"] or receipt["expiring"]):
            status = "expiring"
            action = "repeat checks before expiration"
        entries.append(
            dict(
                technique=technique.id,
                status=status,
                plan=plan,
                receipt=receipt,
                action=action,
                transferability=technique.transferability,
                limitation=technique.transferability_note,
            )
        )
    order = ["failed", "stale", "missing_plan", "missing_receipt", "expiring", "current"]
    entries.sort(key=lambda e: (order.index(e["status"]), e["technique"]))
    # A private pair is a different experiment with fixed controls and duration.
    pilot = {
        k: v for k, v in data["pilot"].items() if k in {"parsed", "alerted", "ended", "reason"}
    }
    date_measurement(pilot)
    verdict = "current"
    if any(e["status"] != "current" for e in entries) or (
        args.pilot
        and (pilot["parsed"] != "pass" or pilot["alerted"] != "pass" or pilot["expiring"])
    ):
        verdict = "action_required"
    if data["invalid"] or "inconclusive" in (pilot["parsed"], pilot["alerted"]):
        verdict = "inconclusive"
    report: dict[str, Any] = dict(
        schema="replicant-scorecard-1",
        as_of=now,
        max_days=args.max_days,
        warn_days=args.warn_days,
        seed=args.seed,
        vendor=args.vendor,
        intensity=args.intensity,
        transport=args.transport,
        scope="Local checks and optional separate FortiGate REP-001 pair",
        local_detection="not_run",
        pilot=pilot,
        next_expiry=min(deadlines, default=None),
        verdict=verdict,
        totals=Counter(e["status"] for e in entries),
        entries=entries,
        outside_scope=outside,
        invalid=data["invalid"],
    )
    if args.history_days is not None:
        if verdict == "inconclusive" or any(
            r["ended"] > now for rows in groups.values() for r in rows
        ):
            report.update(
                verdict="inconclusive",
                reason="Check invalid evidence and completion clocks before reading history.",
            )
        else:
            history = _history(groups, now, args.history_days, args.max_days, args.warn_days)
            report["history"] = history
            for name, metric, maximum in limits:
                if maximum is None:
                    continue
                report["current_verdict"] = verdict
                history[name] = _gap_check(history["durations"], metric, maximum)
                if not history[name]["passed"]:
                    report["verdict"] = "action_required"
    if destination and getattr(args, "expiring_only", False):
        report["suite"] = _renewals(args, {args.vendor: report}, report["verdict"])
    elif destination:
        pending = [
            (row["technique"], args.vendor, NEXT_CHECK[row["status"]])
            for row in entries
            if row["status"] in NEXT_CHECK
        ]
        report["suite"] = write_check_suite(
            args, pending, withheld=report["verdict"] == "inconclusive"
        )
    return report


def _renewals(
    args: argparse.Namespace, profiles: dict[str, dict[str, Any]], verdict: str
) -> dict[str, Any]:
    """Apply the budget once, after ordering all passing pairs by first expiry."""
    if verdict == "inconclusive":
        return write_check_suite(args, [], withheld=True)
    due = sorted(
        (
            min(row["plan"]["expires_at"], row["receipt"]["expires_at"]),
            row["technique"],
            VENDORS.index(vendor),
        )
        for vendor, card in profiles.items()
        for row in card["entries"]
        if row["status"] == "expiring"
    )
    suite = write_check_suite(
        args,
        [(technique, VENDORS[index], "ingest") for _, technique, index in due],
        withheld=False,
    )
    count = suite["cases"]
    suite["renewals"] = [
        dict(case=f"{technique}-{VENDORS[index]}", expires_at=expiry)
        for expiry, technique, index in due[:count]
    ]
    suite["next_deferred_expiry"] = due[count][0] if count < len(due) else None
    return suite


def _matrix(args: argparse.Namespace, now: int) -> dict[str, Any]:
    """Review the same scope at one time and write at most one suite for all profiles."""
    profiles = {}
    for vendor in VENDORS:
        options = vars(args) | dict(
            vendor=vendor, write_suite=None, limit=None, expiring_only=False
        )
        profiles[vendor] = scorecard(argparse.Namespace(**options), now)
    verdicts = {card["verdict"] for card in profiles.values()}
    verdict = next(v for v in ("inconclusive", "action_required", "current") if v in verdicts)
    report: dict[str, Any] = dict(
        schema="replicant-scorecard-matrix-1",
        as_of=now,
        scope="Local plans and loopback receipts across vendor profiles",
        local_detection="not_run",
        verdict=verdict,
        profiles=profiles,
    )
    pending = []
    if verdict != "inconclusive":
        latest: dict[str, dict[str, str]] = defaultdict(dict)
        for vendor, card in profiles.items():
            for row in card["entries"]:
                latest[row["technique"]][vendor] = row["status"]
        report.update(
            latest=dict(sorted(latest.items())),
            totals=Counter(status for group in latest.values() for status in group.values()),
            next_expiry=min(
                (c["next_expiry"] for c in profiles.values() if c["next_expiry"] is not None),
                default=None,
            ),
        )
        pending = [
            (technique, vendor, tier)
            for status, tier in NEXT_CHECK.items()
            for technique in sorted(latest)
            for vendor in VENDORS
            if latest[technique][vendor] == status
        ]
    if getattr(args, "expiring_only", False):
        report["suite"] = _renewals(args, profiles, verdict)
    elif args.write_suite:
        report["suite"] = write_check_suite(args, pending, withheld=verdict == "inconclusive")
    return report


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    evidence_inputs(cli)
    cli.add_argument("--technique", action="append", default=[], help="Repeat to limit catalog IDs")
    cli.add_argument(
        "--vendor",
        action=Once,
        choices=(*VENDORS, "all"),
        default="fortigate",
        help="Review one vendor or use all for a side-by-side scorecard",
    )
    cli.add_argument("--transport", action=Once, choices=("tcp", "udp"), default="tcp")
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument("--intensity", action=Once, choices=("low", "medium", "high"), default="low")
    cli.add_argument("--max-days", action=Once, type=int, default=30)
    cli.add_argument(
        "--warn-days",
        action=Once,
        type=int,
        default=0,
        help="Flag checks expiring within this many days",
    )
    cli.add_argument(
        "--write-suite", action=Once, type=Path, help="New YAML file for missing or expiring checks"
    )
    cli.add_argument(
        "--expiring-only",
        action="store_true",
        help="Export renewals by deadline with --write-suite and positive --warn-days",
    )
    cli.add_argument("--limit", action=Once, type=int, help="Maximum checks to export (1 to 500)")
    cli.add_argument(
        "--history-days",
        action=Once,
        type=int,
        help="Report local status changes and gap durations over the last 1 to 90 days",
    )
    cli.add_argument(
        "--max-gap-seconds",
        action=Once,
        type=int,
        help="Maximum uninterrupted gap in passing evidence per check (requires --history-days)",
    )
    cli.add_argument(
        "--max-total-gap-seconds",
        action=Once,
        type=int,
        help="Maximum combined gap duration per check (requires --history-days)",
    )
    cli.add_argument(
        "--max-gap-count",
        action=Once,
        type=int,
        help="Maximum number of gaps per check (requires --history-days)",
    )
    cli.add_argument("--pilot", action=Once, type=Path)
    cli.add_argument("--current-scope", action=Once, type=Path)
    try:
        report = scorecard(cli.parse_args(), int(time.time()))
    except (ValueError, KeyError, TypeError, OSError, OverflowError, ImportError, AttributeError):
        report = dict(
            verdict="inconclusive",
            local_detection="not_run",
            reason=(
                "Check evidence, preset, ages and pilot scope. "
                "Only --technique and --also-from can repeat. "
                "Gap limits require --history-days. "
                "Renewals require --write-suite and positive --warn-days."
            ),
        )
    print(json.dumps(report, indent=2))
    return {"current": 0, "action_required": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
