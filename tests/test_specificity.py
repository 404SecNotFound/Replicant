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
"""Exercise synthetic false-positive scoring without a SIEM or a network."""

from collections import Counter

import pytest

from replicant.validation.sources.file import parse_cef_line
from tools.specificity import END, START, Alert, dataset, reference, score


@pytest.fixture(scope="module")
def sample():
    data, truth = dataset(1337)
    return data, truth, reference(data)


def test_inputs_are_deterministic_and_unlabeled(sample):
    data, truth, _ = sample
    assert dataset(1337) == (data, truth)
    assert dataset(1338)[0] != data
    assert b"positive" not in data and b"below_minimum" not in data
    rows = [parse_cef_line(line) for line in data.decode().splitlines()]
    assert len(rows) == truth["events"]
    assert min(int(r["FTNTFGTeventtime"]) for r in rows) < START
    assert max(int(r["FTNTFGTeventtime"]) for r in rows) < END
    counts = Counter(r["src"] for r in rows)
    assert len(counts) == 30
    for c in truth["cases"]:
        if c["role"] in {"minimum", "below_minimum"}:
            assert counts[c["src"]] == (8 if c["positive"] else 7)


def test_reference_exposes_periodic_benign_services(sample):
    _, truth, export = sample
    metrics = score(truth, export)
    assert metrics["positive_cases"] == 12
    assert metrics["missed_positive_cases"] == []
    assert metrics["benign_entity_hours"] == 9
    assert metrics["false_alerts_by_role"] == dict(
        below_minimum=0, scheduled_service=6, workstation=0
    )
    assert metrics["false_alerts_per_1000_benign_entity_hours"] == pytest.approx(6000 / 9)


def test_zero_alerts_on_complete_export_means_all_missed(sample):
    _, truth, export = sample
    metrics = score(truth, export.model_copy(update=dict(alerts=[])))
    assert len(metrics["missed_positive_cases"]) == 12
    assert metrics["seconds_from_eighth_callback"] == dict(n=0, p50=None, p95=None)


def test_latency_repeats_and_window_boundaries(sample):
    _, truth, export = sample
    alerts = []
    for i, c in enumerate(t for t in truth["cases"] if t["positive"]):
        alerts.append(
            Alert(
                alert_id=str(i),
                src=c["src"],
                dst=c["dst"],
                dpt=c["dpt"],
                fired_at=c["eligible"] + i,
            )
        )
    repeated = alerts[0].model_copy(update=dict(alert_id="again", fired_at=END - 1))
    warmup = export.alerts[0].model_copy(update=dict(alert_id="warm", fired_at=START - 1))
    metrics = score(truth, export.model_copy(update=dict(alerts=[warmup, repeated, *alerts])))
    assert metrics["seconds_from_eighth_callback"] == dict(n=12, p50=5, p95=11)
    assert metrics["repeat_alerts"] == metrics["warmup_alerts_excluded"] == 1


@pytest.mark.parametrize(
    "updates",
    [
        dict(complete=False),
        dict(parsed_events=0),
        dict(telemetry_sha256="changed"),
        dict(observed_from=START),
        dict(observed_through=END - 2),
    ],
)
def test_incomplete_observation_is_never_scored(sample, updates):
    _, truth, export = sample
    with pytest.raises(ValueError):
        score(truth, export.model_copy(update=updates))


def test_unattributed_and_duplicate_ids_do_not_change_rates(sample):
    _, truth, export = sample
    a = export.alerts[0]
    for alerts in (
        [a, a],
        [a.model_copy(update=dict(src="unknown"))],
        [a.model_copy(update=dict(fired_at=END))],
    ):
        with pytest.raises(ValueError):
            score(truth, export.model_copy(update=dict(alerts=alerts)))
