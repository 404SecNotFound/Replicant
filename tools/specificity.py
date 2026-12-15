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
"""Generate and score a small synthetic REP-001 benchmark entirely from local files."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.core.models import EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.engine import DEFAULT_ANCHOR_EPOCH
from replicant.validation.sources.file import parse_cef_line

START = DEFAULT_ANCHOR_EPOCH + 900
END = START + 1800
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Key = tuple[str, str, int]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Alert(Record):
    alert_id: Name
    src: Name
    dst: Name
    dpt: int
    fired_at: int

    @property
    def key(self) -> Key:
        return self.src, self.dst, self.dpt


class Export(Record):
    telemetry_sha256: Name
    parsed_events: int = Field(ge=0)
    rule: Name
    rule_revision: Name
    parser_revision: Name
    observed_from: int
    observed_through: int
    complete: bool
    alerts: list[Alert]


def dataset(seed: int) -> tuple[bytes, dict[str, Any]]:
    """Assign synthetic entities without revealing the answer in a CEF custom field."""
    if not 0 <= seed <= 2**32 - 1:
        raise ValueError("seed must be an unsigned 32-bit integer")
    rng = random.Random(seed)
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG))
    hosts = rng.sample(orch.entities.internal_hosts, 30)
    destinations = rng.sample(orch.entities.adversary_external, 30)
    events: list[EventRecord] = []
    cases = []
    for group in range(6):
        plan = orch.build_plan(
            RunRequest(
                technique_id="REP-001",
                intensity="medium",
                seed=seed + group,
                duration="45m",
                anchor_epoch=DEFAULT_ANCHOR_EPOCH,
                no_send=True,
            )
        )
        regular = [e for e in plan.events if e.control == "positive"]
        irregular = [e for e in plan.events if e.control == "negative"]
        callbacks = [e for e in regular if START <= e.eventtime < END]
        for role, stream, positive in (
            ("callback", callbacks, True),
            ("minimum", callbacks[:8], True),
            ("below_minimum", callbacks[:7], False),
            ("workstation", [e for e in irregular if e.eventtime < END], False),
            ("scheduled_service", [e for e in regular if e.eventtime < END], False),
        ):
            src, dst = hosts.pop(), destinations.pop()
            cases.append(
                dict(
                    src=src,
                    dst=dst,
                    dpt=stream[0].dpt,
                    role=role,
                    positive=positive,
                    eligible=stream[7].eventtime if positive else None,
                )
            )
            events.extend(e.model_copy(update={"src": src, "dst": dst}) for e in stream)
    rng.shuffle(events)
    events.sort(key=lambda e: e.eventtime)
    lines = [
        orch.render_line(e.model_copy(update={"session_id": i})) for i, e in enumerate(events, 1)
    ]
    telemetry = ("\n".join(lines) + "\n").encode()
    return telemetry, dict(
        seed=seed,
        telemetry_sha256=hashlib.sha256(telemetry).hexdigest(),
        events=len(events),
        warmup_start=DEFAULT_ANCHOR_EPOCH,
        evaluation_start=START,
        evaluation_end_exclusive=END,
        cases=cases,
    )


def reference(telemetry: bytes) -> Export:
    """Numeric spec fixture using only rendered CEF in the evaluation interval."""
    groups: dict[Key, list[tuple[int, int]]] = defaultdict(list)
    for line in telemetry.decode().splitlines():
        row = parse_cef_line(line)
        t = int(row["FTNTFGTeventtime"])
        if START <= t < END and row["proto"] in ("6", "17"):
            groups[row["src"], row["dst"], int(row["dpt"])].append((t, int(row["out"])))

    def cv(values: list[int]) -> float:
        mean = statistics.fmean(values)
        return statistics.pstdev(values) / mean if mean else math.inf

    alerts: list[Alert] = []
    for (src, dst, port), rows in groups.items():
        rows.sort()
        gaps = [b[0] - a[0] for a, b in zip(rows, rows[1:], strict=False)]
        if len(rows) >= 8 and cv(gaps) <= 0.25 and cv([r[1] for r in rows]) <= 0.8:
            alerts.append(
                Alert(
                    alert_id=f"fixture-{len(alerts)}", src=src, dst=dst, dpt=port, fired_at=END - 1
                )
            )
    return Export(
        telemetry_sha256=hashlib.sha256(telemetry).hexdigest(),
        parsed_events=len(telemetry.splitlines()),
        rule="numeric fixture",
        rule_revision="1",
        parser_revision="replicant local CEF",
        observed_from=DEFAULT_ANCHOR_EPOCH,
        observed_through=END - 1,
        complete=True,
        alerts=alerts,
    )


def score(truth: dict[str, Any], export: Export) -> dict[str, Any]:
    """Score only a complete evaluation with a known denominator."""
    if not (
        export.complete
        and export.telemetry_sha256 == truth["telemetry_sha256"]
        and export.parsed_events == truth["events"]
        and export.observed_from <= DEFAULT_ANCHOR_EPOCH
        and export.observed_through >= END - 1
    ):
        raise ValueError("missing, incomplete or mismatched observation")
    cases = {(c["src"], c["dst"], c["dpt"]): c for c in truth["cases"]}
    matches: dict[Key, list[int]] = defaultdict(list)
    ids: set[str] = set()
    warmup = 0
    for a in export.alerts:
        if a.alert_id in ids or a.key not in cases or not DEFAULT_ANCHOR_EPOCH <= a.fired_at < END:
            raise ValueError("duplicate ID, unknown entity or alert outside benchmark")
        ids.add(a.alert_id)
        if a.fired_at < START:
            warmup += 1
            continue
        if cases[a.key]["positive"] and a.fired_at < cases[a.key]["eligible"]:
            raise ValueError("positive alert precedes the eighth callback")
        matches[a.key].append(a.fired_at)

    positives = [k for k, c in cases.items() if c["positive"]]
    benign = [k for k, c in cases.items() if not c["positive"]]
    false = Counter({k: len(matches[k]) for k in benign if matches[k]})
    misses = [k for k in positives if not matches[k]]
    hours = len(benign) * (END - START) / 3600
    latency = sorted(min(matches[k]) - cases[k]["eligible"] for k in positives if matches[k])

    def percentile(p: float) -> int | None:
        return latency[math.ceil(len(latency) * p) - 1] if latency else None

    return dict(
        scope="Synthetic REP-001 fixture only",
        seed=truth["seed"],
        telemetry_sha256=export.telemetry_sha256,
        rule=export.rule,
        rule_revision=export.rule_revision,
        parser_revision=export.parser_revision,
        positive_cases=len(positives),
        missed_positive_cases=misses,
        benign_entities=len(benign),
        benign_entity_hours=hours,
        false_alerts=false.total(),
        false_alerts_per_1000_benign_entity_hours=false.total() * 1000 / hours,
        false_alerts_by_role={
            role: sum(false[k] for k in benign if cases[k]["role"] == role)
            for role in sorted({cases[k]["role"] for k in benign})
        },
        benign_entities_alerted=len(false),
        warmup_alerts_excluded=warmup,
        repeat_alerts=sum(max(0, len(ts) - 1) for ts in matches.values()),
        seconds_from_eighth_callback=dict(
            n=len(latency), p50=percentile(0.5), p95=percentile(0.95)
        ),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--score", type=Path, help="score an existing export instead of building")
    args = parser.parse_args()
    root = args.directory
    try:
        data, truth = dataset(args.seed)
        if args.score:
            if (root / "telemetry.cef").read_bytes() != data or json.loads(
                (root / "truth.json").read_bytes()
            ) != truth:
                raise ValueError("benchmark input changed, check generator revision and seed")
            export = Export.model_validate_json(args.score.read_bytes())
        else:
            root.mkdir(parents=True, exist_ok=False)
            (root / "telemetry.cef").write_bytes(data)
            (root / "truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
            export = reference(data)
            (root / "reference.json").write_text(
                export.model_dump_json(indent=2) + "\n", encoding="utf-8"
            )
        print(json.dumps(score(truth, export), indent=2))
        return 0
    except (OSError, ValueError) as exc:
        print(f"inconclusive: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
