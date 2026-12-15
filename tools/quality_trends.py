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
"""Compare a dated history of synthetic REP-001 rule exports against one fixture."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from tools import specificity


def _delta(pair: dict[str, Any]) -> dict[str, Any]:
    counts = Counter(row["change"] for row in pair["changes"])
    changes = pair.get("positive_changes", [])
    return dict(
        verdict=pair["verdict"],
        new_misses=counts["missed_positive"],
        recovered=counts["recovered_positive"],
        noisier_entities=counts["more_false_alerts"],
        quieter_entities=counts["fewer_false_alerts"],
        slower_positives=sum(row["delay_delta_seconds"] > 0 for row in changes),
        extra_repeat_entities=sum(row["repeat_delta"] > 0 for row in changes),
    )


def _point(observed: int, digest: str, metrics: dict[str, Any]) -> dict[str, Any]:
    misses = len(metrics["missed_positive_cases"])
    positives = metrics["positive_cases"]
    return dict(
        observed_at=observed,
        export_sha256=digest,
        revision=metrics["rule_revision"],
        missed_positives=misses,
        recall=(positives - misses) / positives,
        false_alerts=metrics["false_alerts"],
        false_alerts_by_role=metrics["false_alerts_by_role"],
        repeat_alerts=metrics["repeat_alerts"],
        delay_seconds=metrics["seconds_from_eighth_callback"],
        vs_previous=None,
        vs_first=None,
    )


def trends(seed: int, observations: list[list[str]], now: int) -> dict[str, Any]:
    """Validate every consecutive pair. Never bridge an invalid point or publish partial results."""
    unknown: dict[str, Any] = dict(verdict="inconclusive", detection="not_run")
    if len(observations) < 2:
        return dict(unknown, reason="provide at least two observations")
    if not 0 <= seed < 2**32:
        return dict(unknown, reason="invalid benchmark seed")
    _, truth, expected = specificity._fixture(seed)
    revisions: set[str] = set()
    points = []
    last_time = 0
    for index, (stamp, filename) in enumerate(observations, 1):
        if not (
            stamp.isascii()
            and stamp.isdecimal()
            and len(stamp) <= 12
            and last_time < int(stamp) <= now
        ):
            return dict(unknown, point=index, reason="expected increasing past Unix seconds")
        last_time = int(stamp)
        try:
            current, digest = specificity._read_export(Path(filename), "history")
            if current.rule_revision in revisions:
                return dict(unknown, point=index, reason="repeated rule revision")
            revisions.add(current.rule_revision)
            if index == 1:
                first = previous = current
                first_digest = digest
                continue
            step = specificity.compare(truth, expected, previous, current)
            if index == 2:
                points.append(_point(int(observations[0][0]), first_digest, step["baseline"]))
                cumulative = step
            else:
                cumulative = specificity.compare(truth, expected, first, current)
        except (OSError, ValueError, OverflowError, RecursionError):
            return dict(unknown, point=index, reason="check export completeness, fixture and scope")
        point = _point(last_time, digest, step["candidate"])
        point.update(vs_previous=_delta(step), vs_first=_delta(cumulative))
        points.append(point)
        previous = current

    latest = points[-1]
    worse = any(latest[key]["verdict"] == "regression" for key in ("vs_previous", "vs_first"))
    return dict(
        schema="replicant-trends-1",
        scope="Synthetic REP-001 only",
        detection="not_run",
        seed=seed,
        rule=first.rule,
        parser_revision=first.parser_revision,
        telemetry_sha256=truth["telemetry_sha256"],
        observed_from=first.observed_from,
        observed_through=first.observed_through,
        positive_cases=step["candidate"]["positive_cases"],
        benign_entities=step["candidate"]["benign_entities"],
        points=points,
        verdict="regression" if worse else "no_regression",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument(
        "--point",
        action="append",
        nargs=2,
        default=[],
        metavar=("EPOCH", "EXPORT"),
        help="actual observation time in Unix seconds and export, oldest first",
    )
    args = cli.parse_args()
    result = trends(args.seed, args.point, int(time.time()))
    print(json.dumps(result, indent=2))
    return {"no_regression": 0, "regression": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
