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
"""Compare normalized parser exports for one scenario across all three CEF profiles."""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from replicant.config.settings import VENDORS
from tools import scenario_check
from tools.review_inputs import Once, export_age

_TIME = {
    "fortigate": "Read FTNTFGTeventtime in Unix seconds.",
    "paloalto": "Read rt in Unix seconds.",
    "checkpoint": "Convert rt from milliseconds to whole Unix seconds without rounding.",
}
_TUNNEL = {
    "fortigate": "FTNTFGTtunnelip",
    "paloalto": "PanOSPrivateIPv4",
    "checkpoint": "office_mode_ip",
}
_FIELDS = {
    "qname": "Keep the complete DNS query name including the first label.",
    "vpn_outcome": "Map the VPN action to success or failure separately for each renderer.",
    "src": "Keep src as the original source address string. Check direction and NAT fields.",
    "dst": "Keep dst as the original destination address string. Check direction and NAT fields.",
    "duser": "Preserve the authentication event's duser string and case.",
    "dpt": "Parse dpt as an integer destination port. Check for a source port swap.",
    "out_bytes": "Parse out as integer outbound bytes. Check direction and unit conversion.",
}


def _action(vendor: str, field: str, kind: str) -> str:
    if field == "row":
        if kind == "missing":
            return "Check dropped records and filters. Preserve original one-based line numbers."
        return "Check replay, row expansion and repeated line IDs before comparing fields."
    if kind == "unexpected":
        return f"Leave absent {field} null or omitted. Check for enrichment or carry-over."
    if field == "eventtime":
        return _TIME[vendor]
    if field == "tunnelip":
        return f"Map {_TUNNEL[vendor]} to the assigned VPN address string. Keep src separate."
    return _FIELDS[field]


def _findings(
    faults: dict[str, scenario_check.Faults],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings = []
    work: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    keys = {key for values in faults.values() for key in values}
    for line, field in sorted(keys):
        states = {}
        for vendor, values in faults.items():
            if field != "row" and (line, "row") in values:
                states[vendor] = "unassessed"
            else:
                states[vendor] = values.get((line, field), "pass")
                if states[vendor] != "pass":
                    work[vendor, field, states[vendor]].append(line)
        if "unassessed" in states.values():
            scope = "unassessed"
        elif "pass" not in states.values():
            scope = "all_profiles"
        elif sum(s != "pass" for s in states.values()) == 1:
            scope = "single_profile"
        else:
            scope = "some_profiles"
        findings.append(dict(line=line, field=field, scope=scope, states=states))
    # Resolve row identity first. A missing or duplicated line masks all field checks.
    fixes: list[dict[str, Any]] = [
        dict(
            vendor=v,
            field=f,
            kind=k,
            affected=len(lines),
            first_line=lines[0],
            action=_action(v, f, k),
        )
        for (v, f, k), lines in work.items()
    ]
    fixes.sort(key=lambda r: (r["field"] != "row", -r["affected"], r["first_line"], r["vendor"]))
    return findings, fixes


def compare(exports: list[list[str]], scenario: str, seed: int) -> dict[str, Any]:
    paths = {v: Path(path) for v, path in exports}
    if len(exports) != len(VENDORS) or set(paths) != set(VENDORS):
        raise scenario_check.Inconclusive("provide one export for each profile")
    profiles = {}
    faults: dict[str, scenario_check.Faults] = {v: {} for v in VENDORS}
    digests = set()
    for vendor in VENDORS:
        try:
            result = scenario_check.check(
                vendor, seed, None, paths[vendor], scenario, faults=faults[vendor]
            )
        except (KeyError, ValueError, OSError, TypeError, RecursionError, OverflowError):
            raise scenario_check.Inconclusive(
                f"check the {vendor} export, input digest and scenario plan"
            ) from None
        expected = "fail" if faults[vendor] else "pass"
        if result["verdict"] != expected:
            raise scenario_check.Inconclusive("inconsistent profile diagnostics")
        digests.add(result["plan_sha256"])
        profiles[vendor] = {
            k: result[k]
            for k in (
                "verdict",
                "telemetry_sha256",
                "export_sha256",
                "expected",
                "observed",
                "matched",
                "checks",
            )
        }
    if len(digests) != 1:
        raise scenario_check.Inconclusive("scenario plans differ across profiles")
    findings, fixes = _findings(faults)
    return dict(
        schema="replicant-scenario-comparison-1",
        scenario=scenario,
        seed=seed,
        controls="both",
        plan_sha256=digests.pop(),
        profiles=profiles,
        affected_lines=len({r["line"] for r in findings}),
        findings=findings,
        remediation=fixes,
        verdict="fail" if findings else "pass",
    )


def _age(args: argparse.Namespace, now: int) -> dict[str, Any] | None:
    """Use actual parser observation times, keyed by profile regardless of argument order."""
    if getattr(args, "repeated", False):
        raise scenario_check.Inconclusive("supply scenario, seed and limits once")
    days, limit = args.max_days, args.max_skew_seconds
    if days is None and limit is None and not args.observed_at:
        return None
    if days is None or days < 1 or (limit is not None and limit < 0):
        raise scenario_check.Inconclusive("use a positive maximum age and nonnegative skew limit")
    stamps: dict[str, int] = {}
    for vendor, raw in args.observed_at:
        if vendor not in VENDORS or vendor in stamps or not raw.isascii() or not raw.isdecimal():
            raise scenario_check.Inconclusive("provide one Unix observation time per profile")
        try:
            stamps[vendor] = int(raw)
        except ValueError:
            raise scenario_check.Inconclusive("invalid observation time") from None
    if set(stamps) != set(VENDORS) or not all(0 < stamp <= now for stamp in stamps.values()):
        raise scenario_check.Inconclusive("check all three profile observation times")
    inputs = {v: export_age(stamps[v], now, days) for v in VENDORS}
    first = min(stamps.values())
    oldest = [v for v in VENDORS if stamps[v] == first]
    skew = max(stamps.values()) - first
    expiry = inputs[oldest[0]]["expires_at"]
    status = "current"
    if now >= expiry:
        status = "stale"
    elif limit is not None and skew > limit:
        status = "skew_exceeded"
    return dict(
        inputs=inputs,
        as_of=now,
        max_days=days,
        expires_at=expiry,
        expires_first=oldest,
        skew_seconds=skew,
        max_skew_seconds=limit,
        status=status,
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--scenario", action=Once, choices=scenario_check.SCENARIOS, required=True)
    cli.add_argument("--seed", action=Once, type=int, default=1337)
    cli.add_argument(
        "--max-days", action=Once, type=int, help="Maximum age for every parser export"
    )
    cli.add_argument(
        "--observed-at",
        action="append",
        nargs=2,
        default=[],
        metavar=("PROFILE", "SECONDS"),
        help="Actual observation time in Unix seconds. Supply one per profile with --max-days.",
    )
    cli.add_argument(
        "--max-skew-seconds",
        action=Once,
        type=int,
        help="Maximum time between the earliest and latest observations. Requires --max-days.",
    )
    cli.add_argument("--export", action="append", nargs=2, metavar=("PROFILE", "PATH"), default=[])
    args = cli.parse_args()
    try:
        age = _age(args, int(time.time()))
        result = compare(args.export, args.scenario, args.seed)
        if age is not None:
            result.update(age=age, measured_verdict=result["verdict"])
            if age["status"] != "current" and result["verdict"] == "pass":
                result["verdict"] = "inconclusive"
    except scenario_check.Inconclusive as exc:
        result = dict(verdict="inconclusive", reason=str(exc))
    print(json.dumps(dict(result, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
