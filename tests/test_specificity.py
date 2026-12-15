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

import json
import sys
from collections import Counter

import pytest

from replicant.validation.sources.file import parse_cef_line
from tools.specificity import END, START, Alert, dataset, main, reference, score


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


def _compare(tmp_path, sample, monkeypatch, capsys, *, before=None, after=None):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    baseline, candidate = tmp_path / "before.json", tmp_path / "after.json"
    baseline.write_text(json.dumps({**export.model_dump(), **(before or {})}))
    candidate.write_text(json.dumps({**export.model_dump(), "rule_revision": "2", **(after or {})}))
    monkeypatch.setattr(
        sys, "argv", ["specificity", str(tmp_path), "--compare", str(baseline), str(candidate)]
    )
    code = main()
    output = capsys.readouterr()
    assert not output.err
    return code, json.loads(output.out)


def test_compare_keeps_existing_noise_visible(tmp_path, sample, monkeypatch, capsys):
    code, result = _compare(tmp_path, sample, monkeypatch, capsys)
    assert code == 0 and result["verdict"] == "no_regression"
    assert result["changes"] == []
    assert result["candidate"]["false_alerts"] == result["baseline"]["false_alerts"] == 6
    assert result["candidate"]["rule_revision"] == "2"
    assert len(set(result["export_sha256"].values())) == 2


def test_same_totals_can_hide_a_regression(tmp_path, sample, monkeypatch, capsys):
    _, truth, export = sample
    first, second = [c for c in truth["cases"] if c["positive"]][:2]

    def without(case):
        return [a.model_dump() for a in export.alerts if a.src != case["src"]]

    code, result = _compare(
        tmp_path,
        sample,
        monkeypatch,
        capsys,
        before={"alerts": without(first)},
        after={"alerts": without(second)},
    )
    assert code == 1 and result["verdict"] == "regression"
    assert [c["change"] for c in result["changes"]] == ["recovered_positive", "missed_positive"]
    assert result["changes"][1]["src"] == second["src"]
    assert result["changes"][1]["role"] == "minimum"


def test_noise_cannot_be_offset_by_quieting_other_entities(tmp_path, sample, monkeypatch, capsys):
    _, truth, export = sample
    alerts = [a.model_dump() for a in export.alerts]
    service = next(c for c in truth["cases"] if c["role"] == "scheduled_service")
    workstation = next(c for c in truth["cases"] if c["role"] == "workstation")
    benign = next(a for a in alerts if a["src"] == service["src"])
    new = {**benign, **{k: workstation[k] for k in ("src", "dst", "dpt")}}
    alerts.remove(benign)
    alerts.append(new)
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, after={"alerts": alerts})
    assert code == 1
    assert result["baseline"]["false_alerts"] == result["candidate"]["false_alerts"]
    assert {c["change"] for c in result["changes"]} == {"more_false_alerts", "fewer_false_alerts"}


def test_extra_benign_repeats_and_improvements(tmp_path, sample, monkeypatch, capsys):
    _, truth, export = sample
    services = {c["src"] for c in truth["cases"] if not c["positive"]}
    alerts = [a.model_dump() for a in export.alerts]
    repeat = next(a for a in alerts if a["src"] in services)
    alerts.append(dict(repeat, alert_id="extra"))
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, after={"alerts": alerts})
    assert code == 1
    assert result["changes"][0]["candidate_alerts"] == 2
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, before={"alerts": alerts})
    assert code == 0
    assert result["changes"][0]["change"] == "fewer_false_alerts"


@pytest.mark.parametrize(
    "after",
    [
        {"complete": False},
        {"parsed_events": 0},
        {"rule_revision": "1"},
        {"rule": "other"},
        {"parser_revision": "new"},
        {"observed_through": END},
        {"telemetry_sha256": "wrong"},
        {"events": None},
        {"alerts": ["private-data"]},
    ],
)
def test_comparison_requires_shared_complete_evidence(tmp_path, sample, monkeypatch, capsys, after):
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, after=after)
    assert code == 2 and result["verdict"] == "inconclusive"
    assert "changes" not in result and result["reason"]
    assert "private-data" not in str(result)


@pytest.mark.parametrize("side", ["before", "after"])
def test_compare_detects_drop_plus_duplicate(tmp_path, sample, monkeypatch, capsys, side):
    events = sample[2].model_dump()["events"]
    events[0] = events[1]
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, **{side: {"events": events}})
    assert code == 2 and result["verdict"] == "inconclusive"
    assert "events" in result["reason"]


def test_reordered_rows_are_comparable(tmp_path, sample, monkeypatch, capsys):
    rows = sample[2].model_dump()
    code, result = _compare(
        tmp_path,
        sample,
        monkeypatch,
        capsys,
        after={"events": rows["events"][::-1], "alerts": rows["alerts"][::-1]},
    )
    assert code == 0 and result["changes"] == []


def test_compare_rejects_alert_before_entity_exists(tmp_path, sample, monkeypatch, capsys):
    _, truth, export = sample
    positive = next(c for c in truth["cases"] if c["positive"])
    alerts = [a.model_dump() for a in export.alerts]
    early = next(a for a in alerts if a["src"] == positive["src"])
    early["fired_at"] = START - 1
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, after={"alerts": alerts})
    assert code == 2 and result["verdict"] == "inconclusive"


def test_legacy_single_score_still_works(tmp_path, sample, monkeypatch, capsys):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    path = tmp_path / "legacy.json"
    path.write_text(export.model_dump_json(exclude={"events"}))
    monkeypatch.setattr(sys, "argv", ["specificity", str(tmp_path), "--score", str(path)])
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["false_alerts"] == 6
