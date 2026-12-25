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
"""Replay the REP-001 fixture with two analyst queues. No live alert handling."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from tools import specificity as sp
from tools.review_inputs import Once

# Illustrative continuity tolerance for the synthetic trial only.
TOLERANCE = 0.25


def _profile(rows: list[sp.Event]) -> tuple[float, float] | None:
    if len(rows) < 8:
        return None
    gaps = [b.eventtime - a.eventtime for a, b in zip(rows, rows[1:], strict=False)]
    sizes = [r.out_bytes for r in rows]
    if min(gaps) <= 0 or min(sizes) <= 0:
        return None
    gap, size = statistics.fmean(gaps), statistics.fmean(sizes)
    if statistics.pstdev(gaps) > 0.25 * gap or statistics.pstdev(sizes) > 0.8 * size:
        return None
    return gap, size


def continuity(events: list[sp.Event]) -> dict[str, Any] | None:
    """Describe a stable continuation across two independently checked intervals."""
    if len({r.proto for r in events}) != 1 or any(
        r.proto not in (6, 17) or not DEFAULT_ANCHOR_EPOCH <= r.eventtime < sp.END for r in events
    ):
        return None
    rows = sorted(events, key=lambda r: r.eventtime)
    prior = [r for r in rows if r.eventtime < sp.START]
    current = rows[len(prior) :]
    old, new = _profile(prior), _profile(current)
    if old is None or new is None:
        return None
    bridge = current[0].eventtime - prior[-1].eventtime
    if any(
        abs(value - base) > base * TOLERANCE
        for value, base in ((bridge, old[0]), (new[0], old[0]), (new[1], old[1]))
    ):
        return None
    return dict(
        prior_events=len(prior),
        current_events=len(current),
        bridge_seconds=bridge,
        prior_mean_gap=old[0],
        current_mean_gap=new[0],
        prior_mean_bytes=old[1],
        current_mean_bytes=new[1],
    )


def partition(
    events: list[sp.Event], alerts: list[sp.Alert]
) -> tuple[list[sp.Alert], list[dict[str, Any]]]:
    """Assign each numeric alert using parsed events available at its firing time."""
    groups: dict[sp.Key, list[sp.Event]] = defaultdict(list)
    for row in events:
        groups[row.src, row.dst, row.dpt].append(row)
    primary = []
    review = []
    for alert in alerts:
        detail = continuity([r for r in groups[alert.key] if r.eventtime <= alert.fired_at])
        if detail is None:
            primary.append(alert)
        else:
            review.append(dict(alert=alert.model_dump(), **detail))
    return primary, review


def trial(root: Path, seed: int, *, ongoing: bool = False) -> dict[str, Any]:
    telemetry, truth, expected = sp._fixture(seed, ongoing=ongoing)
    reference = sp.reference(telemetry)
    if not reference.complete or reference.events is None:
        raise ValueError("incomplete reference")
    primary, review = partition(reference.events, reference.alerts)
    candidate = reference.model_copy(
        update=dict(rule_revision="trial-primary-only", alerts=primary)
    )

    # Only the scorer sees labels. Keep the original rule and every review alert.
    comparison = sp.compare(
        truth,
        expected,
        reference,
        candidate,
        max_missed_positives=0,
        max_false_alerts=0,
        max_delay_increase=0,
        max_extra_repeats=0,
    )
    original = Counter(a.model_dump_json() for a in reference.alerts)
    retained = Counter(a.model_dump_json() for a in primary)
    secondary = [sp.Alert.model_validate(r["alert"]) for r in review]
    retained.update(a.model_dump_json() for a in secondary)
    complete = original == retained
    passed = (
        complete
        and comparison["verdict"] == "no_regression"
        and comparison["baseline"]["false_alerts_by_role"]["scheduled_service"] == 6
        and comparison["baseline"]["false_alerts"] == len(review) == 6
        and comparison["compared_positives"] == 12
    )
    summary = dict(
        seed=seed,
        scope="Synthetic REP-001 queue trial only",
        detection="not_run",
        telemetry_sha256=reference.telemetry_sha256,
        reference_alerts=len(reference.alerts),
        primary_alerts=len(primary),
        review_alerts=len(review),
        all_alerts_retained=complete,
        primary_false_alerts=comparison["candidate"]["false_alerts"],
        primary_misses=len(comparison["candidate"]["missed_positive_cases"]),
        prior_activity_risk=len({alert.key for alert in secondary}),
        warning="An ongoing positive with the same history would also require review.",
        verdict="pass" if passed else "fail",
    )
    if ongoing:
        # Measure the actual queues, including the possibility of a lost alert.
        combined = reference.model_copy(update=dict(alerts=primary + secondary))
        combined_metrics = sp.score(truth, combined, expected)
        review_keys = {a.key for a in secondary}
        summary.update(
            scenario="ongoing",
            review_positive_cases=sum(
                c["positive"] and (c["src"], c["dst"], c["dpt"]) in review_keys
                for c in truth["cases"]
            ),
            both_queues_misses=len(combined_metrics["missed_positive_cases"]),
            warning="The verdict checks the primary queue alone. Review both queues.",
        )
    root.mkdir(parents=True, exist_ok=False)
    (root / "telemetry.cef").write_bytes(telemetry)
    for name, payload in (
        ("truth", truth),
        ("reference", reference.model_dump()),
        ("primary", candidate.model_dump()),
        ("review", review),
        ("comparison", comparison),
        ("summary", summary),
    ):
        (root / f"{name}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", type=int, action=Once, default=1337)
    parser.add_argument(
        "--ongoing",
        action="store_true",
        help="Match six positives to service history. Expect the primary queue to fail.",
    )
    args = parser.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise ValueError("supply --seed once")
        result = trial(args.directory, args.seed, ongoing=args.ongoing)
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(verdict="inconclusive", error=type(exc).__name__)))
        return 2
    print(json.dumps(result, indent=2))
    return int(result["verdict"] != "pass")


if __name__ == "__main__":
    raise SystemExit(main())
