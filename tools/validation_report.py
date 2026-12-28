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
"""Write two standalone HTML views of a freshly reviewed local evidence inventory."""

from __future__ import annotations

import argparse
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools import specificity
from tools.coverage_snapshot import DAY, expires_at, snapshot
from tools.refresh_plan import latest_requests
from tools.review_inputs import Once, evidence_inputs, export_age

LABELS = {
    "pass": "Passed",
    "fail": "Failed",
    "not_run": "Not measured",
    "stale": "Stale",
    "inconclusive": "Inconclusive",
}


def _utc(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _table(headers: list[str], records: list[list[str]]) -> str:
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>" for row in records
    )
    return (
        f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _benchmark(args: argparse.Namespace, now: int, limits: dict[str, int]) -> dict[str, Any]:
    if not args.rules:
        return dict(status="not_run")
    # Validate requested roles even if the observation dates withhold the comparison.
    fixture = specificity._fixture(args.seed) if args.max_role_alerts else None
    roles = specificity._role_limits(args.max_role_alerts, fixture[1]) if fixture else {}
    stamps = args.rules_observed_at or args.observed_at or []
    ages = [export_age(stamp, now, args.max_days) for stamp in stamps]
    report: dict[str, Any] = dict(status="inconclusive")
    if args.rules_observed_at:
        report["exports"] = dict(zip(("Baseline", "Candidate"), ages, strict=True))
    if not ages or any(age["status"] == "invalid" for age in ages):
        return report
    if any(age["status"] == "stale" for age in ages):
        return dict(report, status="stale")
    try:
        _, truth, expected = fixture or specificity._fixture(args.seed)
        baseline, candidate = args.rules
        result = specificity._comparison(truth, expected, baseline, candidate, **limits)
    except (ValueError, OSError, OverflowError, RecursionError):
        return report
    # No detections can still give valid miss and noise totals. Keep absolute
    # limits separate from changes relative to the baseline.
    if "candidate" not in result:
        return report
    specificity._check_roles(result, roles, comparison=True)
    new_misses = sum(c["change"] == "missed_positive" for c in result["changes"])
    noisier = sum(c["change"] == "more_false_alerts" for c in result["changes"])
    checks = result.get("candidate_checks", {}) | specificity._positive_summary(
        result.get("positive_checks", []), limits
    )
    return dict(
        report,
        status="regression" if new_misses or noisier else "no_regression",
        checks=checks,
        role_checks=result.get("role_checks", {}),
        baseline_roles=result["baseline"]["false_alerts_by_role"],
        seed=args.seed,
        observed=min(stamps),
        metrics=result["candidate"],
        new_misses=new_misses,
        noisier=noisier,
        digests=result["export_sha256"],
    )


def _candidate_limits(checks: dict[str, Any]) -> str:
    labels = {
        "missed_positives": "Missed positives",
        "false_alerts": "False alerts",
        "delay_seconds": "First alert (seconds)",
        "positive_repeats": "Repeat alerts",
    }
    rows = []
    for name, check in checks.items():
        observed = str(check["observed"])
        if check["passed"] is None:
            observed, outcome = "Not measured", "No detections"
        elif "evaluated" in check:
            outcome = f'{check["exceeded"]} of {check["evaluated"]} exceeded'
        else:
            outcome = "Within limit" if check["passed"] else "Exceeded"
        rows.append([labels[name], str(check["maximum"]), observed, outcome])
    body = "<h3>Candidate limits</h3>" + _table(["Measure", "Limit", "Observed", "Result"], rows)
    if "delay_seconds" in checks or "positive_repeats" in checks:
        body += (
            "<p>Delay starts at the eighth callback. Repeats count alerts after the first. "
            "Each observed value is the highest among detected positives.</p>"
        )
    return body


def _numeric_section(data: dict[str, Any], analyst: bool) -> str:
    dates = ""
    if "exports" in data:
        rows = []
        for role, age in data["exports"].items():
            observed = _utc(age["observed_at"]) if age["expires_at"] is not None else "Unknown"
            deadline = _utc(age["expires_at"]) if age["expires_at"] is not None else "Unknown"
            rows.append([role, age["status"].title(), observed, deadline])
        dates = _table(["Rule export", "Age status", "Observed", "First stale"], rows)
    label = data["status"]
    if label in LABELS:
        return f"<p>{LABELS[label]}. A comparison needs two complete, dated exports.</p>" + dates
    row = data["metrics"]
    misses = len(row["missed_positive_cases"])
    count = row["positive_cases"]
    alerts = row["false_alerts"]
    heading = "Regression" if label == "regression" else "No relative regression"
    body = (
        f"<h3>{heading}</h3><p>{misses} of {count} positive cases missed. "
        f'{alerts} false alerts across {row["benign_entities"]} benign entities. '
        f'Compared with baseline, {data["new_misses"]} newly missed cases and '
        f'{data["noisier"]} benign entities with increased alerts. '
        "Existing false alerts can remain.</p>"
        f'<p>Oldest observation {_utc(data["observed"])}</p>'
    )
    if data["checks"]:
        body += _candidate_limits(data["checks"])
    if data["role_checks"]:
        rows = [
            [
                role,
                str(data["baseline_roles"][role]),
                str(check["observed"]),
                str(check["maximum"]),
                "Within limit" if check["passed"] else "Exceeded",
            ]
            for role, check in sorted(data["role_checks"].items())
        ]
        body += "<h3>False alert limits by role</h3>" + _table(
            ["Benign role", "Baseline", "Candidate", "Limit", "Candidate result"], rows
        )
    body += dates
    if analyst:
        roles = [[k, str(v)] for k, v in sorted(row["false_alerts_by_role"].items())]
        body += _table(["Benign role", "Candidate alerts"], roles)
        body += f'<p>Seed {data["seed"]}</p>'
        body += _table(["Export", "SHA-256"], [[k, v] for k, v in data["digests"].items()])
    return body


def _passed(row: dict[str, Any]) -> bool:
    return bool(row["generated"] == "pass" and (row["tier"] == "plan" or row["received"] == "pass"))


@dataclass
class _Requests:
    earlier: set[str] = field(default_factory=set)
    recovered: set[str] = field(default_factory=set)
    passing: list[dict[str, Any]] = field(default_factory=list)
    failed: int = 0
    stale: int = 0
    nonstandard: int = 0


def _requests(data: dict[str, Any]) -> _Requests | None:
    """Compare like requests without crediting stale or unverifiable observations."""
    if data["invalid"]:
        return None
    result = _Requests()
    for row in data["runs"]:
        if row["reason"] == "nonstandard validation settings":
            result.nonstandard += 1
        elif row["reason"]:
            return None
    for latest, runs in latest_requests(data["runs"]):
        result.earlier.update(r["run"] for r in runs if r["run"] != latest["run"])
        if latest["stale"]:
            result.stale += 1
        elif not _passed(latest):
            result.failed += 1
        else:
            result.passing.append(latest)
            if any(
                r["ended"] < latest["ended"] and not r["stale"] and not _passed(r) for r in runs
            ):
                result.recovered.add(latest["run"])
    return result


def _summary(requests: _Requests | None) -> str:
    title = "<section><h2>Latest local requests</h2>"
    if requests is None:
        return title + (
            "<p>Latest request summary withheld. Review excluded packs, request identity "
            "and completion clocks before comparing runs.</p></section>"
        )
    return title + f"""<dl>
<div><dt>Latest results</dt>
<dd>{len(requests.passing)} passing · {requests.failed} failed · {requests.stale} stale</dd></div>
<div><dt>Passed after failure</dt><dd>{len(requests.recovered)}</dd></div>
<div><dt>Other runs</dt>
<dd>{len(requests.earlier)} earlier · {requests.nonstandard} nonstandard</dd></div>
</dl><p>Each standard request groups one technique, preset, seed, tier and transport.
A later pass after a verified failure counts once under passing. The run totals below
retain every observation.</p></section>"""


def _renewals(
    requests: _Requests | None, data: dict[str, Any], warn_days: int, *, analyst: bool
) -> str:
    """Only comparable, latest passes are candidates for routine renewal."""
    title = "<section><h2>Upcoming local renewals</h2>"
    if requests is None:
        return (
            title + "<p>Renewals withheld until the latest requests can be verified.</p></section>"
        )
    if not requests.passing:
        return title + "<p>No current passing standard requests.</p></section>"

    horizon = data["as_of"] + warn_days * DAY
    # latest_requests already orders equal deadlines by request identity.
    ordered = sorted(requests.passing, key=lambda row: row["ended"])
    deadlines = [(expires_at(row["ended"], data["max_days"]), row) for row in ordered]
    due = [(deadline, row) for deadline, row in deadlines if deadline <= horizon]
    unit = "day" if warn_days == 1 else "days"
    summary = f"""<dl>
<div><dt>Due within {warn_days} {unit}</dt><dd>{len(due)}</dd></div>
<div><dt>First stale</dt><dd>{_utc(deadlines[0][0])}</dd></div></dl>
<p>Only the latest passing standard requests qualify. Investigate failed checks
and review stale evidence separately.</p>"""
    if analyst and due:
        summary += _table(
            ["Entry", "Run", "Preset · seed · tier · transport", "First stale"],
            [[row["technique"], row["run"], _preset(row), _utc(deadline)] for deadline, row in due],
        )
    return title + summary + "</section>"


def _preset(item: dict[str, Any]) -> str:
    return f'{item["intensity"]} · {item["seed"]} · {item["tier"]} · {item["transport"]}'


def _deadlines(
    data: dict[str, Any], benchmark: dict[str, Any], warn_days: int, requests: _Requests | None
) -> tuple[str, bool]:
    """Count every current observation once, even when it failed."""
    observations: dict[str, list[int]] = {"Plan only": [], "Ingest": []}
    active = []
    for row in data["runs"]:
        if not row["stale"]:
            category = "Plan only" if row["tier"] == "plan" else "Ingest"
            observations[category].append(row["ended"])
            if requests is None or row["run"] not in requests.earlier:
                active.append(row["ended"])
    if "observed" in benchmark:
        observations["Synthetic comparison"] = [benchmark["observed"]]
        active.append(benchmark["observed"])
    if "ended" in data["pilot"]:
        observations["Lab pair"] = [data["pilot"]["ended"]]
        active.append(data["pilot"]["ended"])

    horizon = data["as_of"] + warn_days * DAY
    rows = []
    due = any(expires_at(t, data["max_days"]) <= horizon for t in active)
    for label, times in observations.items():
        if times:
            deadlines = [expires_at(t, data["max_days"]) for t in times]
            n = sum(deadline <= horizon for deadline in deadlines)
            rows.append([label, str(len(times)), str(n), _utc(min(deadlines))])
    if not rows:
        return (
            "<section><h2>Evidence deadlines</h2>"
            "<p>No current evidence has a deadline.</p></section>",
            False,
        )
    unit = "day" if warn_days == 1 else "days"
    table = _table(["Evidence", "Current", f"Due within {warn_days} {unit}", "First stale"], rows)
    return (
        '<section class="deadlines"><h2>Evidence deadlines</h2>'
        + table
        + "<p>These are the first seconds outside the age limit. Counts include failed "
        "checks and earlier runs. Only unreplaced runs prompt a refresh. "
        "Regenerate this report before relying on it after a deadline.</p></section>",
        due,
    )


def _inventory(data: dict[str, Any], requests: _Requests | None) -> str:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    limits = {t.id: t.transferability for t in catalog.techniques}
    rows = []
    for item in data["runs"]:
        stale = item["stale"]
        technique = item["technique"]
        if stale:
            action = "Repeat after review · " + ", ".join(stale)
        elif not _passed(item):
            action = "Investigate the failed checks"
        elif item["tier"] == "plan":
            action = "Check separate receipt evidence"
        else:
            action = "Review the rule independently"
        role = ""
        if requests is not None:
            if item["reason"]:
                role = " · Nonstandard request"
            elif item["run"] in requests.earlier:
                role = " · Earlier run"
                action = "Retain for history and review the latest request"
            elif item["run"] in requests.recovered:
                role = " · Latest after failure"
            else:
                role = " · Latest request"
        rows.append(
            [
                technique + " · " + limits.get(technique, "unknown"),
                f'{item["run"]} · {_utc(item["ended"])}{role}',
                _preset(item),
                "Stale" if stale else item["generated"],
                (
                    "Not measured"
                    if item["tier"] == "plan"
                    else ("Stale" if stale else item["received"])
                ),
                "Already stale" if stale else _utc(expires_at(item["ended"], data["max_days"])),
                action,
            ]
        )
    html = "<section><h2>Local evidence by run</h2>"
    if rows:
        html += _table(
            [
                "Entry · scope",
                "Run · completion",
                "Preset · seed · tier · transport",
                "Plan",
                "Receipt",
                "First stale",
                "Next step",
            ],
            rows,
        )
        html += "<p>Inspect failed runs in the corresponding REPORT.md and result.json. "
        html += "Review parser-only entries against their enrichment limits.</p>"
    else:
        html += "<p>No matching local runs were available.</p>"
    if data["invalid"]:
        html += "<h3>Excluded packs</h3><p>Review the originals before assigning a vendor.</p>"
        html += _table(["Run ID"], [[run] for run in data["invalid"]])
    return html + "</section>"


def _page(data: dict[str, Any], benchmark: dict[str, Any], *, analyst: bool, warn_days: int) -> str:
    rows = data["runs"]
    current = [row for row in rows if not row["stale"]]
    stale = len(rows) - len(current)
    excluded = len(data["invalid"])
    passed = sum(_passed(row) for row in current)
    failed = len(current) - passed
    receipt = [r for r in current if r["tier"] == "ingest"]
    received = sum(r["received"] == "pass" for r in receipt)
    lab = data["pilot"]
    status = LABELS[lab["alerted"]]
    title = "Analyst evidence review" if analyst else "Executive validation brief"
    local = f"{passed} passed · {failed} failed" if current else "No current local runs"
    loopback = (
        f"{received} passed · {len(receipt)-received} failed"
        if receipt
        else "No current loopback measurements"
    )
    requests = _requests(data)
    deadlines, due = _deadlines(data, benchmark, warn_days, requests)
    advice = []
    if lab["alerted"] == "fail":
        advice.append("Investigate the failed paired rule outcome with the lab owner.")
    if requests is not None and requests.failed:
        advice.append("Investigate the latest failed local requests.")
    if failed and (requests is None or failed > requests.failed):
        if requests is None or requests.nonstandard:
            advice.append("Investigate the failed runs in the local inventory.")
        else:
            advice.append("Investigate earlier failures and compare them with the latest runs.")
    if due:
        advice.append("Refresh due evidence before its deadline.")
    if stale or excluded:
        advice.append("Review expired, changed or excluded packs before reusing evidence.")
    if not current:
        advice.append("Collect a current plan and check its local receipt.")
    if benchmark["status"] in ("stale", "inconclusive"):
        advice.append("Review the synthetic comparison inputs and their observation dates.")
    if benchmark["status"] == "regression":
        advice.append("Review the synthetic regression against the baseline export.")
    if any(c["passed"] is False for c in benchmark.get("checks", {}).values()):
        advice.append("Review the exceeded candidate limits on the synthetic benchmark.")
    over = sorted(
        role for role, check in benchmark.get("role_checks", {}).items() if not check["passed"]
    )
    if over:
        advice.append("Review false alerts above the limits for " + escape(", ".join(over)) + ".")
    if lab["alerted"] != "pass":
        advice.append("A successful paired lab observation remains unconfirmed.")
    else:
        advice.append("Restrict the paired outcome to the supplied scope and observation window.")
    findings = "".join(f"<li>{item}</li>" for item in advice)
    reason = escape(lab.get("reason", ""))
    note = f"<p>Review the pilot evidence ({reason}).</p>" if reason else ""
    unit = "day" if data["max_days"] == 1 else "days"
    detail = _inventory(data, requests) if analyst else ""
    style = Path(__file__).with_suffix(".css").read_text(encoding="utf-8")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Replicant · {title}</title><style>{style}</style></head><body><main>
<header><small>REPLICANT &nbsp; / &nbsp; {escape(data["vendor"])}</small>
<h1>{title}</h1><p>{_utc(data["as_of"])} · Maximum evidence age {data["max_days"]} {unit}</p>
</header>
<section><h2>Review priorities</h2><ul>{findings}</ul></section>
{_summary(requests)}
{_renewals(requests, data, warn_days, analyst=analyst)}
{deadlines}
<section><h2>Local validation</h2>
<dl><div><dt>Current runs</dt><dd>{local}</dd></div>
<div><dt>Loopback receipt</dt><dd>{loopback}</dd></div>
<div><dt>Outside current results</dt><dd>{stale} stale · {excluded} excluded</dd></div></dl>
<p>Counts represent runs. A repeated check counts again. Receipt is a subset of current
runs. Excluded packs may have an unknown vendor.</p></section>
<section><h2>REP-001 synthetic benchmark</h2>{_numeric_section(benchmark,analyst)}</section>
<section><h2>REP-001 paired lab evidence</h2>
<dl><div><dt>Field mapping</dt><dd>{LABELS[lab["parsed"]]}</dd></div>
<div><dt>Lab rule outcome</dt><dd>{status}</dd></div></dl>{note}
<p>Only a separately supplied pair can establish a scoped lab result.
The owner must confirm provenance and query completeness.</p></section>
{detail}<footer>Point-in-time review · Regenerate after evidence or checkout changes.
No live systems were contacted to create this report.</footer></main></body></html>
"""


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    evidence_inputs(cli)
    cli.add_argument(
        "--out", action=Once, type=Path, required=True, help="new private report directory"
    )
    cli.add_argument("--vendor", action=Once, choices=VENDORS, default="fortigate")
    cli.add_argument("--max-days", action=Once, type=int, default=30)
    cli.add_argument(
        "--warn-days", action=Once, type=int, default=7, help="Upcoming deadline window in days"
    )
    cli.add_argument("--pilot", action=Once, type=Path)
    cli.add_argument("--current-scope", action=Once, type=Path)
    cli.add_argument("--rules", action=Once, type=Path, nargs=2, metavar=("BASELINE", "CANDIDATE"))
    cli.add_argument("--seed", action=Once, type=int, default=1337, help="synthetic benchmark seed")
    cli.add_argument(
        "--observed-at",
        type=int,
        action="append",
        help="Rule observation in Unix seconds. Repeat for multiple times or supply the oldest.",
    )
    cli.add_argument(
        "--rules-observed-at",
        type=int,
        nargs=2,
        action=Once,
        metavar=("BASELINE", "CANDIDATE"),
        help="Rule observation times in Unix seconds, in export order",
    )
    cli.add_argument(
        "--max-missed-positives", type=int, action=Once, help="Maximum candidate misses"
    )
    cli.add_argument(
        "--max-false-alerts", type=int, action=Once, help="Maximum candidate benign alerts"
    )
    cli.add_argument(
        "--max-role-alerts",
        action="append",
        nargs=2,
        default=[],
        metavar=("ROLE", "MAXIMUM"),
        help="Maximum candidate false alerts for a benign role. Repeat for distinct roles.",
    )
    cli.add_argument(
        "--max-delay-seconds",
        type=int,
        action=Once,
        help="Maximum first-alert delay per detected positive",
    )
    cli.add_argument(
        "--max-positive-repeats",
        type=int,
        action=Once,
        help="Maximum additional alerts per detected positive",
    )
    args = cli.parse_args()
    now = int(time.time())
    try:
        if getattr(args, "repeated", False) or (args.rules_observed_at and args.observed_at):
            raise ValueError("supply each option once and use one observation time format")
        if args.warn_days < 0:
            raise ValueError("expected a nonnegative warning window")
        limits = specificity._limits(
            None,
            None,
            args.max_missed_positives,
            args.max_false_alerts,
            args.max_delay_seconds,
            args.max_positive_repeats,
        )
        if (args.rules and args.vendor != "fortigate") or (
            (args.observed_at or args.rules_observed_at or limits or args.max_role_alerts)
            and not args.rules
        ):
            raise ValueError("invalid benchmark scope")
        data = snapshot(
            args.directory,
            args.vendor,
            now,
            args.max_days,
            args.pilot,
            args.current_scope,
            details=True,
            also_from=args.also_from,
        )
        benchmark = _benchmark(args, now, limits)
        brief = _page(data, benchmark, analyst=False, warn_days=args.warn_days)
        detail = _page(data, benchmark, analyst=True, warn_days=args.warn_days)
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        for filename, page in (("executive.html", brief), ("analyst.html", detail)):
            with (args.out / filename).open("x", encoding="utf-8") as stream:
                stream.write(page)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, ImportError, RecursionError):
        print(
            "Cannot write reports. Check evidence, scope and a new output directory.",
            file=sys.stderr,
        )
        return 2
    return 1 if data["invalid"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
