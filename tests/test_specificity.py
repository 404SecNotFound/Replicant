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
    # The first exported alert can belong to an entity that appears only after warm-up.
    seen = {(e.src, e.dst, e.dpt) for e in export.events if e.eventtime < START}
    active = next(a for a in export.alerts if a.key in seen)
    warmup = active.model_copy(update=dict(alert_id="warm", fired_at=START - 1))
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


def _compare(tmp_path, sample, monkeypatch, capsys, *, before=None, after=None, options=()):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    baseline, candidate = tmp_path / "before.json", tmp_path / "after.json"
    baseline.write_text(json.dumps({**export.model_dump(), **(before or {})}))
    candidate.write_text(json.dumps({**export.model_dump(), "rule_revision": "2", **(after or {})}))
    monkeypatch.setattr(
        sys,
        "argv",
        ["specificity", str(tmp_path), "--compare", str(baseline), str(candidate), *options],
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


def _execute(monkeypatch, capsys, directory, *options):
    monkeypatch.setattr(sys, "argv", ["specificity", str(directory), *map(str, options)])
    code = main()
    out = capsys.readouterr()
    return code, json.loads(out.out) if out.out else out.err


@pytest.mark.parametrize("seed", [1337, 1, 4294967295])
def test_exercise_reproduces_each_comparison(tmp_path, monkeypatch, capsys, seed):
    root = tmp_path / "exercise"
    code, summary = _execute(monkeypatch, capsys, root, "--seed", seed, "--exercise")
    assert code == 0 and summary["status"] == "pass"
    assert summary == json.loads((root / "exercise.json").read_bytes())
    assert "synthetic" in summary["scope"].lower()
    assert summary["seed"] == seed
    assert (root / "EXERCISE.md").is_file()
    expected = {
        "unchanged": (0, "no_regression", None),
        "missed": (1, "regression", "minimum"),
        "noisy": (1, "regression", "below_minimum"),
        "incomplete": (2, "inconclusive", None),
    }
    assert set(summary["cases"]) == set(expected)
    for case, (exit_code, verdict, role) in expected.items():
        outcome = summary["cases"][case]
        assert outcome["matched"] is True
        assert outcome["observed"] == outcome["expected"] == verdict
        rc, replay = _execute(
            monkeypatch,
            capsys,
            root,
            "--seed",
            seed,
            "--compare",
            root / "reference.json",
            root / f"{case}.json",
        )
        assert rc == exit_code
        assert replay == json.loads((root / f"{case}.comparison.json").read_bytes())
        if role:
            assert len(replay["changes"]) == 6
            assert all(row["role"] == role for row in replay["changes"])
        if case == "incomplete":
            assert "parsed events" in replay["reason"] and "changes" not in replay
        if case == "unchanged":
            assert replay["changes"] == []
            assert replay["baseline"]["false_alerts"] == 6
    assert not (root / "scope.json").exists()


def test_exercise_never_replaces_evidence(tmp_path, monkeypatch, capsys):
    path = tmp_path / "reference.json"
    path.write_text("preserve this export")
    assert _execute(monkeypatch, capsys, tmp_path, "--exercise")[0] == 2
    assert path.read_text() == "preserve this export"


@pytest.mark.parametrize("defect", ["wrong_entity", "wrong_verdict", "unrelated_error"])
def test_exercise_fails_when_the_comparator_is_wrong(tmp_path, monkeypatch, capsys, defect):
    from tools import specificity

    compare = specificity.compare

    def broken(truth, expected, baseline, candidate):
        if defect == "unrelated_error" and not candidate.complete:
            raise ValueError("mismatched parser")
        result = compare(truth, expected, baseline, candidate)
        if result["changes"]:
            if defect == "wrong_entity":
                result["changes"][0]["src"] = "unrelated"
            elif defect == "wrong_verdict":
                result["verdict"] = "no_regression"
        return result

    monkeypatch.setattr(specificity, "compare", broken)
    root = tmp_path / "exercise"
    code, report = _execute(monkeypatch, capsys, root, "--exercise")
    assert code == 1 and report["status"] == "fail"
    assert any(not row["matched"] for row in report["cases"].values())


def _shifted(sample):
    # Trade delays and repeats between two positives without changing either aggregate.
    _, truth, export = sample
    first, second = [case for case in truth["cases"] if case["positive"]][:2]

    def alerts(delay_a, delay_b):
        rows = [a.model_dump() for a in export.alerts]
        for case, delay in [(first, delay_a), (second, delay_b)]:
            alert = next(row for row in rows if row["src"] == case["src"])
            alert["fired_at"] = case["eligible"] + delay
            if delay == 14:
                rows.append(dict(alert, alert_id="repeat", fired_at=END - 1))
        return rows[::-1]

    return first, second, {"alerts": alerts(4, 14)}, {"alerts": alerts(14, 4)}


@pytest.mark.parametrize(
    ("options", "exceeded"),
    [
        ((), []),
        (("--max-delay-increase", "10", "--max-extra-repeats", "1"), []),
        (("--max-delay-increase", "9"), ["delay"]),
        (("--max-extra-repeats", "0"), ["repeats"]),
        (("--max-extra-repeats", "0", "--max-delay-increase", "0"), ["delay", "repeats"]),
    ],
)
def test_unchanged_aggregates_cannot_hide_positive_alert_changes(
    tmp_path, sample, monkeypatch, capsys, options, exceeded
):
    first, second, before, after = _shifted(sample)
    code, result = _compare(
        tmp_path, sample, monkeypatch, capsys, before=before, after=after, options=options
    )
    assert code == int(bool(exceeded))
    assert result["verdict"] == ("regression" if exceeded else "no_regression")
    assert result["changes"] == []
    for field in ("repeat_alerts", "seconds_from_eighth_callback"):
        assert result["candidate"][field] == result["baseline"][field]
    worse, better = result["positive_changes"]
    assert [worse["src"], better["src"]] == [first["src"], second["src"]]
    assert worse["baseline_delay_seconds"] == 4 and worse["candidate_delay_seconds"] == 14
    assert worse["baseline_repeats"] == 0 and worse["candidate_repeats"] == 1
    assert worse["delay_delta_seconds"] == 10 and worse["repeat_delta"] == 1
    assert better["delay_delta_seconds"] == -10 and better["repeat_delta"] == -1
    assert worse["exceeded"] == exceeded and better["exceeded"] == []
    if options:
        assert result["compared_positives"] == 12
        assert result["limits"] == {
            flag[2:].replace("-", "_"): int(value)
            for flag, value in zip(options[::2], options[1::2], strict=True)
        }
    else:
        assert "limits" not in result


def test_limits_require_valid_comparable_telemetry(tmp_path, sample, monkeypatch, capsys):
    limits = ("--max-delay-increase", "0")
    data = sample[2].model_dump()
    data["events"][-1] = data["events"][0]
    code, result = _compare(
        tmp_path, sample, monkeypatch, capsys, after={"events": data["events"]}, options=limits
    )
    assert code == 2 and result["verdict"] == "inconclusive"
    assert "parsed events" in result["reason"] and "positive_changes" not in result


def test_no_shared_positives_leave_limits_unmeasured_without_masking_a_miss(
    tmp_path, sample, monkeypatch, capsys
):
    limits = ("--max-extra-repeats", "0")
    no_alerts = {"alerts": []}
    code, result = _compare(
        tmp_path, sample, monkeypatch, capsys, before=no_alerts, after=no_alerts, options=limits
    )
    assert code == 2 and result["verdict"] == "inconclusive"
    assert result["compared_positives"] == 0 and result["reason"]
    code, result = _compare(tmp_path, sample, monkeypatch, capsys, after=no_alerts, options=limits)
    assert code == 1 and result["compared_positives"] == 0
    assert sum(change["change"] == "missed_positive" for change in result["changes"]) == 12


@pytest.mark.parametrize("flag", ["--max-delay-increase", "--max-extra-repeats"])
def test_invalid_limits_never_create_a_fixture(tmp_path, monkeypatch, capsys, flag):
    root = tmp_path / "unused"
    rc, err = _execute(monkeypatch, capsys, root, flag, "0")
    assert rc == 2 and "--compare" in err
    rc, report = _execute(monkeypatch, capsys, root, "--compare", "a", "b", flag, "-1")
    assert rc == 2 and "nonnegative" in report["reason"]
    assert not root.exists()


@pytest.mark.parametrize("legacy", [True, False])
def test_single_score_rejects_positive_alert_during_warmup(
    tmp_path, sample, monkeypatch, capsys, legacy
):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    contents = export.model_dump()
    if legacy:
        del contents["events"]
    positive = next(c for c in truth["cases"] if c["positive"])
    next(a for a in contents["alerts"] if a["src"] == positive["src"])["fired_at"] = START - 1
    path = tmp_path / "early.json"
    path.write_text(json.dumps(contents))
    rc, err = _execute(monkeypatch, capsys, tmp_path, "--score", path)
    assert rc == 2 and "attributed" in err


@pytest.mark.parametrize("name", ["truth", "before", "after", "score"])
def test_duplicate_keys_never_count_as_complete_evidence(
    name, tmp_path, sample, monkeypatch, capsys
):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    for key, obj in {
        "truth": truth,
        "before": export.model_dump(),
        "score": export.model_dump(),
        "after": {**export.model_dump(), "rule_revision": "2"},
    }.items():
        raw = json.dumps(obj)
        if key == name:
            field = "seed" if key == "truth" else "alerts"
            raw = '{"' + field + '":"private-value",' + raw[1:]
        (tmp_path / f"{key}.json").write_text(raw)
    options = (
        ("--score", tmp_path / "score.json")
        if name == "score"
        else ("--compare", tmp_path / "before.json", tmp_path / "after.json")
    )
    code, output = _execute(monkeypatch, capsys, tmp_path, *options)
    assert code == 2
    assert "inconclusive" in str(output) and "private-value" not in str(output)


@pytest.mark.parametrize(("misses", "noise", "exit_code"), [(0, 6, 0), (0, 5, 1), (1, 0, 1)])
def test_same_noisy_revisions_must_meet_absolute_limits(
    tmp_path, sample, monkeypatch, capsys, misses, noise, exit_code
):
    code, report = _compare(
        tmp_path,
        sample,
        monkeypatch,
        capsys,
        options=("--max-missed-positives", str(misses), "--max-false-alerts", str(noise)),
    )
    assert code == exit_code and report["changes"] == []
    assert report["verdict"] == ("regression" if code else "no_regression")
    assert report["candidate_checks"] == {
        "missed_positives": {"maximum": misses, "observed": 0, "passed": True},
        "false_alerts": {"maximum": noise, "observed": 6, "passed": noise >= 6},
    }


@pytest.mark.parametrize(
    ("maximum", "delta", "exit_code"), [(11, False, 1), (12, False, 0), (12, True, 2), (0, True, 1)]
)
def test_persistent_misses_can_be_checked_without_shared_detections(
    tmp_path, sample, monkeypatch, capsys, maximum, delta, exit_code
):
    limits = ["--max-missed-positives", str(maximum)]
    if delta:
        limits.extend(["--max-delay-increase", "0"])
    empty = {"alerts": []}
    code, report = _compare(
        tmp_path, sample, monkeypatch, capsys, before=empty, after=empty, options=limits
    )
    assert code == exit_code
    assert report["candidate_checks"]["missed_positives"]["observed"] == 12
    assert report["candidate_checks"]["missed_positives"]["passed"] == (maximum >= 12)
    assert report["verdict"] == ("no_regression", "regression", "inconclusive")[exit_code]


def test_absolute_allowance_cannot_hide_a_new_miss(tmp_path, sample, monkeypatch, capsys):
    code, report = _compare(
        tmp_path,
        sample,
        monkeypatch,
        capsys,
        after={"alerts": []},
        options=("--max-missed-positives", "12"),
    )
    assert report["candidate_checks"]["missed_positives"]["passed"]
    assert code == 1 and report["verdict"] == "regression"


@pytest.mark.parametrize(
    ("change", "status"),
    [
        ("steady", 0),
        ("repeat", 1),
        ("warmup", 0),
        ("missing", 1),
        ("partial", 2),
        ("legacy", 2),
        ("duplicate", 2),
    ],
)
def test_single_export_limits_require_parsed_rows(
    tmp_path, sample, monkeypatch, capsys, change, status
):
    data, truth, export = sample
    (tmp_path / "telemetry.cef").write_bytes(data)
    (tmp_path / "truth.json").write_text(json.dumps(truth))
    obj = export.model_dump()
    service = next(c for c in truth["cases"] if c["role"] == "scheduled_service")
    alert = next(a for a in obj["alerts"] if a["src"] == service["src"])
    if change in ("warmup", "repeat"):
        obj["alerts"].append(
            dict(alert, alert_id="second", fired_at=START - 1 if change == "warmup" else END - 1)
        )
    elif change == "missing":
        obj["alerts"] = []
    elif change == "partial":
        obj["complete"] = False
    elif change == "legacy":
        del obj["events"]
    elif change == "duplicate":
        obj["events"][-1] = obj["events"][0]
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(obj))
    code, report = _execute(
        monkeypatch,
        capsys,
        tmp_path,
        "--score",
        path,
        "--max-false-alerts",
        "6",
        "--max-missed-positives",
        "0",
    )
    assert code == status and report["verdict"] == ("pass", "fail", "inconclusive")[status]
    if code == 2:
        assert report["reason"] and "candidate_checks" not in report
    else:
        assert report["candidate_checks"]["false_alerts"]["observed"] == (
            7 if change == "repeat" else 0 if change == "missing" else 6
        )
        assert report["candidate_checks"]["missed_positives"]["observed"] == (
            12 if change == "missing" else 0
        )


@pytest.mark.parametrize(
    "flag",
    [
        "--max-missed-positives",
        "--max-false-alerts",
        "--max-delay-seconds",
        "--max-positive-repeats",
    ],
)
def test_absolute_limits_need_a_measurement_and_nonnegative_values(
    tmp_path, monkeypatch, capsys, flag
):
    root = tmp_path / "unused"
    for mode in ([], ["--exercise"]):
        code, err = _execute(monkeypatch, capsys, root, *mode, flag, "0")
        assert code == 2 and "--score" in err and not root.exists()
    code, report = _execute(monkeypatch, capsys, root, "--score", "unused", flag, "-1")
    assert code == 2 and "nonnegative" in report["reason"] and not root.exists()


@pytest.mark.parametrize("delay,repeats,status", [(1369, 1, 0), (1368, 1, 1), (1369, 0, 1)])
def test_flat_positive_limits_in_both_modes(
    tmp_path, sample, monkeypatch, capsys, delay, repeats, status
):
    # REP-001 medium, seed 1337. The slowest tuples fire at END - 1.
    first, _, _, altered = _shifted(sample)
    opts = ["--max-delay-seconds", str(delay), "--max-positive-repeats", str(repeats)]
    code, pair = _compare(
        tmp_path, sample, monkeypatch, capsys, before=altered, after=altered, options=opts
    )
    assert code == status and pair["changes"] == []
    assert pair["verdict"] == ("regression" if status else "no_regression")
    code, single = _execute(
        monkeypatch, capsys, tmp_path, "--score", tmp_path / "after.json", *opts
    )
    assert code == status and single["verdict"] == ("fail" if status else "pass")
    checks = pair["positive_checks"]
    assert len(checks) == 12 and checks == single["positive_checks"]
    assert (
        single["limits"]
        == pair["limits"]
        == {"max_delay_seconds": delay, "max_positive_repeats": repeats}
    )
    assert (
        checks[0]["src"] == first["src"]
        and checks[0]["delay_seconds"] == 14
        and checks[0]["repeats"] == 1
    )
    assert checks[0]["exceeded"] == (["repeats"] if repeats == 0 else [])
    assert sum("delay" in r["exceeded"] for r in checks) == (2 if delay < 1369 else 0)


def test_recovered_positive_checked_and_benign_repeats_excluded(
    tmp_path, sample, monkeypatch, capsys
):
    first, _, _, altered = _shifted(sample)
    _, truth, _ = sample
    service = next(c for c in truth["cases"] if c["role"] == "scheduled_service")
    benign = next(a for a in altered["alerts"] if a["src"] == service["src"])
    altered["alerts"].append(dict(benign, alert_id="benign-repeat"))
    before = {"alerts": [a for a in altered["alerts"] if a["src"] != first["src"]]}
    code, report = _compare(
        tmp_path,
        sample,
        monkeypatch,
        capsys,
        before=before,
        after=altered,
        options=["--max-positive-repeats", "0", "--max-extra-repeats", "0"],
    )
    assert code == 1 and report["changes"][0]["change"] == "recovered_positive"
    assert report["positive_changes"] == [] and report["compared_positives"] == 11
    assert [r["src"] for r in report["positive_checks"] if r["exceeded"]] == [first["src"]]


@pytest.mark.parametrize("other_limit,status", [([], 2), (["--max-missed-positives", "0"], 1)])
def test_no_positive_is_never_a_timing_pass(
    tmp_path, sample, monkeypatch, capsys, other_limit, status
):
    missing = {"alerts": []}
    opts = ["--max-delay-seconds", "0", *other_limit]
    code, pair = _compare(
        tmp_path, sample, monkeypatch, capsys, before=missing, after=missing, options=opts
    )
    assert code == status and pair["positive_checks"] == []
    code, single = _execute(
        monkeypatch, capsys, tmp_path, "--score", tmp_path / "after.json", *opts
    )
    assert code == status and single["positive_checks"] == []
    if status == 2:
        assert pair["verdict"] == single["verdict"] == "inconclusive" and single["reason"]


@pytest.mark.parametrize(
    "flag",
    ["--max-delay-seconds", "--max-positive-repeats", "--max-false-alerts", "--max-delay-increase"],
)
def test_repeated_limits_cannot_relax_policy(tmp_path, sample, monkeypatch, capsys, flag):
    code, data = _compare(tmp_path, sample, monkeypatch, capsys, options=[flag, "0", flag, "2000"])
    assert code == 2 and data["verdict"] == "inconclusive" and "candidate" not in data


@pytest.mark.parametrize("flag", ["--max-delay-seconds", "--max-positive-repeats"])
def test_positive_limits_require_verified_rows(tmp_path, sample, monkeypatch, capsys, flag):
    code, report = _compare(
        tmp_path, sample, monkeypatch, capsys, after={"events": None}, options=[flag, "0"]
    )
    assert code == 2 and "positive_checks" not in report
    code, report = _execute(
        monkeypatch, capsys, tmp_path, "--score", tmp_path / "after.json", flag, 0
    )
    assert code == 2 and "positive_checks" not in report


def test_benchmark_excludes_normalized_endpoint_even_if_it_rounds_down(sample, monkeypatch):
    from replicant.core.orchestrator import Orchestrator

    # Each irregular control ends exactly at the exclusive 45-minute boundary.
    # Emulate both integer timestamps produced by floating-point summation.
    build = Orchestrator.build_plan
    outputs = []
    for stamp in (END, END - 1):

        def shifted(self, request, stamp=stamp):
            plan = build(self, request)
            final = next(e for e in reversed(plan.events) if e.control == "negative")
            assert final.eventtime in (END, END - 1)
            plan.events[plan.events.index(final)] = final.model_copy(update={"eventtime": stamp})
            return plan

        monkeypatch.setattr(Orchestrator, "build_plan", shifted)
        outputs.append(dataset(1337))
    assert outputs[0][1]["events"] == 820
    assert outputs[0][1]["telemetry_sha256"] == outputs[1][1]["telemetry_sha256"]
    assert sample[:2] == outputs[0] == outputs[1]
