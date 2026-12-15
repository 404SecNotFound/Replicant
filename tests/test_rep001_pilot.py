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
"""Only synthetic exports. A fixture pass cannot promote the lab pilot."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tools.rep001_pilot import review

NOW = 1_750_100_000
REV = dict(
    lab="fixture",
    parser="fixture parser",
    parser_revision="2",
    rule_id="fixture rule",
    rule_revision="3",
)


@pytest.fixture
def pair(tmp_path: Path) -> Path:
    return make_pair(tmp_path)


def make_pair(tmp_path: Path) -> Path:
    def stamp(epoch):
        return datetime.fromtimestamp(epoch, UTC).isoformat()

    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(manifest_dir=str(tmp_path)))
    scope = dict(
        owner="test", revision=REV, clocks_checked=True, state_isolated=True, settle_seconds=120
    )
    (tmp_path / "scope.json").write_text(json.dumps(scope))
    for i, c in enumerate(("positive", "negative")):
        anchor = NOW - 4000 + i * 2000
        run = "RUN-20250616T010101Z-" + str(i) * 6
        result = orch.run(
            RunRequest(
                technique_id="REP-001",
                intensity="medium",
                duration="15m",
                seed=1337,
                controls=c,
                anchor_epoch=anchor,
                no_send=True,
                pace="plan",
            ),
            run_id=run,
        )
        manifest = json.loads(result.manifest_path.read_text())
        count = len(result.plan.events)
        counts = {"positive": 0, "negative": 0, c: count}
        manifest.update(
            controls=c,
            planned_control_counts=counts,
            emitted_control_counts=counts,
            marker_attestation="applied: ReplicantSynthetic (fixture)",
            started_at=stamp(anchor),
            ended_at=stamp(anchor + 900),
            transport="udp",
            target="fixture",
            send_stats=dict(errors=0, sends=count, oversize=0),
        )
        (tmp_path / f"{c}.manifest.json").write_text(json.dumps(manifest))
        events = [
            dict(
                run_id=run,
                src=e.src,
                dst=e.dst,
                dpt=e.dpt,
                eventtime=e.eventtime,
                proto=e.proto,
                out_bytes=e.out_bytes,
            )
            for e in result.plan.events
        ]
        alert = dict(
            run_id=run,
            src=events[0]["src"],
            dst=events[0]["dst"],
            dpt=events[0]["dpt"],
            rule_id=REV["rule_id"],
            rule_revision=REV["rule_revision"],
            alert_id=c,
            fired_at=events[7]["eventtime"] + 3,
        )
        export = dict(
            run_id=run,
            revision=REV,
            complete=True,
            query_start=anchor,
            observed_through=anchor + 1020,
            raw_count=count,
            events=events[::-1],
            alerts=[alert] if not i else [],
        )
        (tmp_path / f"{c}.json").write_text(json.dumps(export))
    return tmp_path


def test_scoped_pair_with_unordered_events(pair):
    report = review(pair, NOW)
    assert report["verdict"] == "pass", report
    assert report["positive"]["seconds_from_eighth_event"] == 3
    assert report["negative"]["matched"] == 0
    assert len(report["input_sha256"]) == 5


@pytest.mark.parametrize(
    ("file", "key", "value", "verdict"),
    [
        ("positive", "alerts", [], "fail"),
        ("positive", "alerts.0.rule_revision", "old", "inconclusive"),
        ("positive", "alerts.0.fired_at", NOW - 3999, "inconclusive"),
        ("positive", "alerts.0.fired_at", NOW - 2979, "inconclusive"),
        ("positive", "alerts.0.dpt", 9999, "inconclusive"),
        ("negative", "revision.parser_revision", "old", "inconclusive"),
        ("negative", "run_id", "RUN-wrong", "inconclusive"),
        ("negative", "complete", False, "inconclusive"),
        ("negative", "observed_through", NOW - 981, "inconclusive"),
        ("negative", "observed_through", NOW + 1, "inconclusive"),
        ("negative", "raw_count", 15, "fail"),
        ("negative", "events.0.out_bytes", 0, "fail"),
        ("negative", "events.0.eventtime", NOW, "fail"),
        ("negative.manifest", "status", "running", "inconclusive"),
        ("negative.manifest", "controls", "positive", "inconclusive"),
        ("positive.manifest", "speed", 60, "inconclusive"),
        ("positive.manifest", "send_stats.errors", 1, "inconclusive"),
        ("scope", "clocks_checked", False, "inconclusive"),
    ],
)
def test_bad_evidence(pair, file, key, value, verdict):
    path = pair / f"{file}.json"
    data = json.loads(path.read_text())
    *prefix, field = key.split(".")
    item = data
    for k in prefix:
        item = item[int(k) if k.isnumeric() else k]
    item[field] = value
    path.write_text(json.dumps(data))
    assert review(pair, NOW)["verdict"] == verdict


def test_benign_alert_counts_against_specificity(pair):
    path = pair / "negative.json"
    data = json.loads(path.read_text())
    row = data["events"][0]
    data["alerts"] = [
        dict(
            run_id=row["run_id"],
            src=row["src"],
            dst=row["dst"],
            dpt=row["dpt"],
            rule_id=REV["rule_id"],
            rule_revision=REV["rule_revision"],
            alert_id="benign-1",
            fired_at=row["eventtime"] + 2,
        )
    ]
    path.write_text(json.dumps(data))
    report = review(pair, NOW)
    assert report["negative"]["matched"] == 1
    assert report["verdict"] == "fail"


def test_absent_export_is_inconclusive(tmp_path):
    assert review(tmp_path, NOW)["verdict"] == "inconclusive"
