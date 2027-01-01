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
"""Compare two recorded decisions on the same private synthetic REP-001 evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, ValidationError

from tools.evidence_json import load_evidence
from tools.rep001_pilot import Export, Name, Record, review
from tools.review_inputs import Once

Outcome = Literal["match", "quiet", "inconclusive"]
CONTROLS = ("positive", "negative")
SIDES = ("a", "b")
METHODS = ("normal", "assisted")


class Design(Record):
    reference_revision: Name
    weakened_revision: Name


class Decision(Record):
    positive: Outcome
    negative: Outcome
    decision: Literal["approve", "withhold"]
    started_at: int
    decided_at: int
    flagged_at: int | None


class Form(Record):
    packet_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    method: Literal["normal", "assisted"]
    gap: Outcome
    a: Decision
    b: Decision


def _packet(root: Path, now: int) -> tuple[dict[str, Any], str, str]:
    """Require one clean reference and one measured rule failure on identical inputs."""
    design_data = (root / "design.json").read_bytes()
    design = Design.model_validate(load_evidence(design_data))
    pairs = {s: review(root / s, now) for s in SIDES}
    a, b = pairs["a"], pairs["b"]
    if {a["verdict"], b["verdict"]} != {"pass", "fail"} or any(
        pair[c]["stage"] != "rule" for pair in pairs.values() for c in CONTROLS
    ):
        raise ValueError("need one reference and one rule regression with complete evidence")
    if a["revision"] == b["revision"] or a["revision"] != {
        **b["revision"],
        "rule_revision": a["revision"]["rule_revision"],
    }:
        raise ValueError("only the rule revision may differ")
    for pair in pairs.values():
        revision = (
            design.reference_revision if pair["verdict"] == "pass" else design.weakened_revision
        )
        if pair["revision"]["rule_revision"] != revision:
            raise ValueError("observations disagree with the declared reference and weakened copy")
    if {i for c in CONTROLS for i in a[c]["alert_ids"]} & {
        i for c in CONTROLS for i in b[c]["alert_ids"]
    }:
        raise ValueError("alert identity reused across revisions")
    for c in CONTROLS:
        name = f"{c}.manifest.json"
        if a["input_sha256"][name] != b["input_sha256"][name] or any(
            a[c][k] != b[c][k] for k in ("query_start", "deadline", "observed_through")
        ):
            raise ValueError("manifests or observation windows differ")

    gap_data = (root / "gap.json").read_bytes()
    gap = Export.model_validate(load_evidence(gap_data))
    # Require an actual subset of a checked positive run. An incomplete flag alone
    # or an unrelated export would not exercise a missing-telemetry decision.
    side = "a" if gap.revision.model_dump() == a["revision"] else "b"
    source = (root / side / "positive.json").read_bytes()
    if hashlib.sha256(source).hexdigest() != pairs[side]["input_sha256"]["positive.json"]:
        raise ValueError("positive export changed while reading")
    full = Export.model_validate(load_evidence(source))
    if (
        gap.complete
        or gap.alerts
        or not Counter(gap.events) < Counter(full.events)
        or gap != full.model_copy(update={"events": gap.events, "complete": False, "alerts": []})
    ):
        raise ValueError("need an incomplete positive export with missing rows and no alerts")

    hashes = {s: pairs[s]["input_sha256"] for s in SIDES}
    hashes["design.json"] = hashlib.sha256(design_data).hexdigest()
    hashes["gap.json"] = hashlib.sha256(gap_data).hexdigest()
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return pairs, digest, "a" if a["verdict"] == "fail" else "b"


def _score(
    form: Form, expected: dict[str, dict[str, str]], regressed: str, observed: int, now: int
) -> dict[str, Any]:
    result: dict[str, Any] = {"gap": form.gap}
    for side, decision in (("a", form.a), ("b", form.b)):
        start, end, flag = decision.started_at, decision.decided_at, decision.flagged_at
        if not (observed <= start <= end <= now) or (flag is not None and not start <= flag <= end):
            raise ValueError("review times outside the allowed interval")
        accurate = all(getattr(decision, c) == expected[side][c] for c in CONTROLS)
        approved = decision.decision == "approve"
        if side == regressed:
            correct = accurate and not approved and flag is not None
            result["caught_regression"] = correct
        else:
            correct = accurate and approved and flag is None
        result[side] = dict(
            positive=decision.positive,
            negative=decision.negative,
            decision=decision.decision,
            correct=correct,
            sign_off_seconds=end - start if approved else None,
            withheld_seconds=None if approved else end - start,
            seconds_to_flag=None if flag is None else flag - start,
        )
    result["all_correct"] = form.gap == "inconclusive" and all(result[s]["correct"] for s in SIDES)
    return result


def evaluate(root: Path, now: int, form: str | None = None) -> dict[str, Any]:
    """Return an unfilled form or score both methods. Never expose input rows on error."""
    stage = "packet"
    try:
        pairs, digest, regressed = _packet(root, now)
        if form is not None:
            blank = dict.fromkeys(Decision.model_fields)
            return dict(packet_sha256=digest, method=form, a=blank, b=blank.copy(), gap=None)
        observed = pairs["a"]["negative"]["observed_through"]
        result: dict[str, Any] = dict(
            verdict="scored",
            scope="One synthetic REP-001 comparison. Times and provenance are owner-supplied.",
            packet_sha256=digest,
            regressed_revision=regressed,
            expected={
                s: {c: "match" if pairs[s][c]["matched"] else "quiet" for c in CONTROLS}
                for s in SIDES
            },
            expected_gap="inconclusive",
            normal_minus_assisted_seconds=None,
        )
        overlaps = []
        for method in METHODS:
            stage = method
            data = (root / f"{method}.json").read_bytes()
            record = Form.model_validate(load_evidence(data))
            if record.packet_sha256 != digest or record.method != method:
                raise ValueError("form belongs to a different method or packet")
            result[method] = _score(record, result["expected"], regressed, observed, now)
            result[method]["form_sha256"] = hashlib.sha256(data).hexdigest()
            # Each method times two separate decisions. Different methods may run in parallel.
            if max(record.a.started_at, record.b.started_at) < min(
                record.a.decided_at, record.b.decided_at
            ):
                overlaps.append(method)
        correct = all(result[m]["all_correct"] for m in METHODS)
        timing: dict[str, Any] = dict(
            status="incorrect" if not correct else "overlap" if overlaps else "comparable",
            overlapping_methods=overlaps,
            normal_minus_assisted=None,
        )
        result["timing"] = timing
        if correct and not overlaps:
            deltas = {}
            for side in SIDES:
                key = "withheld_seconds" if side == regressed else "sign_off_seconds"
                deltas[side] = result["normal"][side][key] - result["assisted"][side][key]
            result["normal_minus_assisted_seconds"] = deltas
            timing["normal_minus_assisted"] = dict(
                seconds_to_flag=result["normal"][regressed]["seconds_to_flag"]
                - result["assisted"][regressed]["seconds_to_flag"],
                decision_seconds=sum(deltas.values()),
            )
        return result
    except (OSError, ValidationError):
        reason = "unreadable or invalid record"
    except ValueError as exc:
        reason = str(exc)
    return dict(verdict="inconclusive", stage=stage, reason=reason)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--form", action=Once, choices=METHODS, help="print an empty review form")
    args = parser.parse_args()
    if getattr(args, "repeated", False):
        result = dict(verdict="inconclusive", stage="options", reason="supply --form once")
    else:
        result = evaluate(args.directory, int(time.time()), args.form)
    print(json.dumps(result, indent=2))
    return 2 if result.get("verdict") == "inconclusive" else 0


if __name__ == "__main__":
    raise SystemExit(main())
