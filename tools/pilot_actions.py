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
"""Prioritize repairs from a freshly computed private REP-001 pilot review."""

from __future__ import annotations

from typing import Any, NamedTuple


class Advice(NamedTuple):
    priority: int
    recommendation: str
    verify: str


# Only reviewer-defined codes and field names reach this output. Never copy a raw export.
_ADVICE = {
    "limits": Advice(
        1,
        "Use each option once, positive days and nonnegative alert limits. "
        "A sign-off deadline needs an age limit and cannot be in the past.",
        "Rerun the review with the agreed settings.",
    ),
    "inputs": Advice(
        1,
        "Recover missing originals or repeat malformed exports with unique JSON keys.",
        "Confirm all five files pass input validation.",
    ),
    "current_scope": Advice(
        1,
        "Ask the owner to confirm the deployed settings in a separate current scope file.",
        "Preserve the recorded scope. Collect a fresh pair if the approved settings changed.",
    ),
    "preconditions": Advice(
        1,
        "Confirm clock alignment and isolate rule state before collecting a fresh pair.",
        "Verify both prerequisites with the lab owner.",
    ),
    "pair": Advice(
        1,
        "Reconcile run IDs, collector settings and versions. Repeat overlapping runs.",
        "Confirm the positive search ends before both benign start times.",
    ),
    "reused_alert": Advice(
        1,
        "Trace the shared alert ID to the original records and check run attribution.",
        "Confirm each alert belongs to just one control.",
    ),
    "manifest": Advice(
        1,
        "Inspect the final send record, preset, marker decision and counters. Preserve originals.",
        "Use complete terminal manifests and repeat any unsupported run.",
    ),
    "plan": Advice(
        1,
        "Check the entity summary, parameters and counts against the matching generator revision.",
        "Rebuild the expected control and verify every planned row.",
    ),
    "observation": Advice(
        1,
        "Check run and revision scope. Repeat the complete query through the deadline.",
        "Verify the search includes the first event and full settling interval.",
    ),
    "receipt": Advice(
        1,
        "Reconcile raw marker counts against the collector and final manifest.",
        "Resolve losses or extra records before comparing parsed fields.",
    ),
    "mapping": Advice(
        1,
        "Check the parser mapping and row associations against raw records.",
        "Repeat parsing and verify exact rows including duplicate counts.",
    ),
    "alert_identity": Advice(
        1,
        "Check alert IDs, rule revisions, tuples and timestamps against the source.",
        "Repeat the export with unambiguous attribution for each alert.",
    ),
    "alert_before_eighth_event": Advice(
        1,
        "Check event clocks, earlier rule state and alert attribution.",
        "Verify the first positive alert follows eligibility at the eighth event.",
    ),
    "renew_before_sign_off": Advice(
        1,
        "Collect a fresh pair before the planned sign-off.",
        "Verify the earlier run remains current through the requested second.",
    ),
    "refresh": Advice(
        1,
        "Preserve the historical result and collect a fresh pair under approved settings.",
        "Confirm the earlier run end is within the agreed age limit before tuning.",
    ),
    "missed_positive": Advice(
        2,
        "Check rule enablement, grouping and the eight-event minimum.",
        "After resolving evidence gaps, verify a matching positive alert on a fresh pair.",
    ),
    "benign_alert": Advice(
        2,
        "Inspect the benign match, grouping and retained rule state.",
        "Repeat both controls and verify benign silence while retaining the positive alert.",
    ),
    "delay_seconds": Advice(
        3,
        "Compare ingestion lag and the rule evaluation schedule with the agreed delay.",
        "Measure from the eighth event to the first matching positive alert on a fresh pair.",
    ),
    "positive_repeats": Advice(
        3,
        "Inspect repeated matches and correlation grouping for the positive tuple.",
        "Verify additional alerts meet the limit and the first positive still fires.",
    ),
}


def action_plan(result: dict[str, Any]) -> dict[str, Any]:
    """Project a review into a minimal plan without changing the review decision."""
    actions: list[dict[str, Any]] = []

    def add(code: str, control: str, **details: Any) -> None:
        advice = _ADVICE[code]
        actions.append(
            dict(
                code=code,
                control=control,
                priority=advice.priority,
                recommendation=advice.recommendation,
                verify=advice.verify,
                **details,
            )
        )

    if "stage" in result:
        # Reused identities invalidate both sides even if individual rule checks ran.
        add(result["stage"], "pair", issues=result.get("issues", []))
    else:
        checks = result.get("checks", {})
        stale = checks.get("age", {}).get("status") == "stale"
        if stale:
            add("refresh", "pair")
        elif checks.get("sign_off", {}).get("covered") is False:
            add(
                "renew_before_sign_off",
                "pair",
                short_by_seconds=checks["sign_off"]["short_by_seconds"],
            )
        for control in ("positive", "negative"):
            row = result[control]
            stage = row["stage"]
            if stage == "rule":
                if row["verdict"] == "fail":
                    add("missed_positive" if control == "positive" else "benign_alert", control)
                continue
            details = {
                k: row[k]
                for k in (
                    "issues",
                    "shortfall_seconds",
                    "receipt_delta",
                    "missing",
                    "unexpected",
                    "duplicate_excess",
                )
                if k in row
            }
            if stage == "mapping":
                details["fields"] = sorted(row["field_differences"])
            add(stage, control, **details)
        if not stale:
            for name in ("delay_seconds", "positive_repeats"):
                limit = checks.get(name, {})
                if limit.get("passed") is False:
                    add(name, "positive", observed=limit["observed"], maximum=limit["maximum"])
    return dict(
        verdict=result["verdict"],
        measured_verdict=result.get("measured_verdict", result["verdict"]),
        actions=sorted(actions, key=lambda row: row["priority"]),
    )
