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
"""Compare dated observations of the synthetic REP-001 medium benchmark."""

import json
import sys

import pytest

from tools import specificity


@pytest.fixture(scope="module")
def history(tmp_path_factory):
    root = tmp_path_factory.mktemp("trends")
    data, truth, expected = specificity._fixture(1337)
    (root / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(root, data, truth, expected)
    return root


def run(monkeypatch, capsys, *paths, times=None, seed=1337, options=()):
    from tools.quality_trends import main

    args = ["quality_trends", "--seed", str(seed), *options]
    for i, path in enumerate(paths):
        args.extend(["--point", str(times[i] if times else 1700000000 + i), str(path)])
    monkeypatch.setattr(sys, "argv", args)
    code = main()
    output = capsys.readouterr()
    assert not output.err
    assert not any(x in output.out for x in ("10.20.", "203.0.113.", "private-value", "fixture-0"))
    data = json.loads(output.out)
    assert data["detection"] == "not_run"
    return code, data


def test_regression_and_recovery_keep_the_original_denominator(history, monkeypatch, capsys):
    code, data = run(
        monkeypatch,
        capsys,
        *(history / (name + ".json") for name in ("reference", "missed", "noisy", "unchanged")),
    )
    assert code == 0 and data["verdict"] == "no_regression"
    assert data["positive_cases"] == 12 and data["benign_entities"] == 18
    a, b, c, d = data["points"]
    assert a["vs_previous"] is None and a["vs_first"] is None
    assert b["vs_previous"]["new_misses"] == 6
    assert b["missed_positives"] == 6 and b["recall"] == 0.5
    assert c["vs_previous"]["recovered"] == c["vs_previous"]["noisier_entities"] == 6
    assert c["false_alerts"] == 12 and c["false_alerts_by_role"]["below_minimum"] == 6
    assert d["vs_previous"]["quieter_entities"] == 6
    assert d["vs_first"]["verdict"] == d["vs_previous"]["verdict"] == "no_regression"
    assert d["delay_seconds"]["n"] == 12
    assert len({row["export_sha256"] for row in data["points"]}) == 4


def test_unresolved_loss_survives_flat_followup(history, tmp_path, monkeypatch, capsys):
    old = history / "missed.json"
    repeat = tmp_path / "repeat.json"
    repeat.write_text(json.dumps(dict(json.loads(old.read_bytes()), rule_revision="repeat")))
    code, data = run(monkeypatch, capsys, history / "reference.json", old, repeat)
    latest = data["points"][-1]
    assert code == 1 and latest["vs_previous"]["verdict"] == "no_regression"
    assert latest["vs_first"]["new_misses"] == 6


def test_flat_totals_cannot_hide_a_transfer(history, tmp_path, monkeypatch, capsys):
    original = json.loads((history / "reference.json").read_bytes())
    paths = []
    truth = specificity.dataset(1337)[1]
    for i in (0, 1):
        data = dict(original, rule_revision=str(i))
        positives = [
            a
            for a in original["alerts"]
            if a["src"] in {c["src"] for c in truth["cases"] if c["positive"]}
        ]
        data["alerts"] = [a for a in original["alerts"] if a != positives[i]]
        paths.append(tmp_path / str(i))
        paths[-1].write_text(json.dumps(data))
    code, report = run(monkeypatch, capsys, *paths)
    before, after = report["points"]
    assert code == 1 and before["missed_positives"] == after["missed_positives"] == 1
    assert after["vs_previous"]["new_misses"] == after["vs_previous"]["recovered"] == 1


@pytest.mark.parametrize(
    "fault",
    [
        "one",
        "future",
        "zero",
        "unordered",
        "tie",
        "repeat",
        "seed",
        "incomplete",
        "ambiguous",
        "unreadable",
        "parser",
        "rule",
        "window",
        "count",
        "row",
    ],
)
def test_no_series_from_incompatible_points(history, tmp_path, monkeypatch, capsys, fault):
    first = history / "reference.json"
    last = history / "unchanged.json"
    mid = tmp_path / "private-value"
    data = json.loads((history / "missed.json").read_bytes())
    options = {}
    if fault in ("future", "zero", "unordered", "tie"):
        options["times"] = {
            "future": [1, 2, 9999999999],
            "zero": [0, 1, 2],
            "unordered": [2, 1, 3],
            "tie": [1, 1, 2],
        }[fault]
    elif fault == "seed":
        options["seed"] = 7
    elif fault == "repeat":
        last = first
    elif fault == "incomplete":
        data["complete"] = False
    elif fault in ("parser", "rule"):
        data["parser_revision" if fault == "parser" else "rule"] = "private-value"
    elif fault == "window":
        data["observed_from"] -= 1
    elif fault == "count":
        del data["events"]
    elif fault == "row":
        data["events"].pop()
    if fault != "unreadable":
        raw = json.dumps(data)
        mid.write_text('{"alerts":[],' + raw[1:] if fault == "ambiguous" else raw)
    paths = [first] if fault == "one" else [first, mid, last]
    code, result = run(monkeypatch, capsys, *paths, **options)
    assert code == 2 and result["verdict"] == "inconclusive" and "points" not in result


@pytest.mark.parametrize(
    ("age", "state", "status"),
    [
        (0, "current", 0),
        (23 * 86400, "current", 0),
        (23 * 86400 + 1, "expiring", 0),
        (30 * 86400, "expiring", 0),
        (30 * 86400 + 1, "stale", 2),
    ],
)
def test_freshness_uses_the_observation_clock(history, monkeypatch, capsys, age, state, status):
    from tools import quality_trends

    last = 1700000000
    monkeypatch.setattr(quality_trends.time, "time", lambda: last + age)
    code, report = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / "unchanged.json",
        times=[last - 40 * 86400, last],
        options=["--max-days", "30", "--warn-days", "7"],
    )
    assert code == status
    assert report["schema"] == "replicant-trends-2"
    assert report["max_days"] == 30 and report["warn_days"] == 7
    assert report["checked_at"] == last + age
    first, latest = report["points"]
    assert first["freshness"] == "stale"
    assert first["expires_at"] == last - 10 * 86400 + 1
    assert report["freshness"] == latest["freshness"] == state
    assert report["expires_at"] == latest["expires_at"] == last + 30 * 86400 + 1
    assert report["trend_verdict"] == latest["vs_first"]["verdict"] == "no_regression"
    assert report["verdict"] == ("inconclusive" if status else "no_regression")


def test_historical_regression_remains_visible_at_expiry(history):
    from tools.quality_trends import trends

    series = [["100", str(history / "reference.json")], ["200", str(history / "missed.json")]]
    original = trends(1337, series, 999999)
    assert original["verdict"] == "regression" and original["schema"] == "replicant-trends-1"
    assert "freshness" not in original and "expires_at" not in original["points"][0]
    for warn in (None, 0, 2):
        fresh = trends(1337, series, 200 + 86400, max_days=1, warn_days=warn)
        assert fresh["verdict"] == "regression"
        assert fresh["freshness"] == ("expiring" if warn else "current")
        stale = trends(1337, series, 201 + 86400, max_days=1, warn_days=warn)
        assert stale["trend_verdict"] == "regression" and stale["verdict"] == "inconclusive"
        assert stale["points"][-1]["vs_first"]["new_misses"] == 6
        assert stale["points"][-1]["vs_previous"] == original["points"][-1]["vs_previous"]


@pytest.mark.parametrize(
    "options",
    [
        ["--max-days", "0"],
        ["--max-days", "-1"],
        ["--warn-days", "1"],
        ["--max-days", "1", "--warn-days", "-1"],
        ["--seed", "1337"],
        ["--max-days", "1", "--max-days", "2"],
        ["--max-days", "1", "--warn-days", "0", "--warn-days", "1"],
    ],
)
def test_invalid_policy_withholds_history(history, monkeypatch, capsys, options):
    code, report = run(
        monkeypatch, capsys, history / "reference.json", history / "unchanged.json", options=options
    )
    assert code == 2 and "points" not in report and "freshness" not in report


def test_cannot_skip_invalid_expired_history(history, monkeypatch, capsys):
    code, report = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / "incomplete.json",
        history / "unchanged.json",
        options=["--max-days", "1"],
    )
    assert code == 2 and report["point"] == 2 and "trend_verdict" not in report
    assert "points" not in report and "freshness" not in report


@pytest.mark.parametrize(
    "fixture,measure,total",
    [("reference", "false_alerts", 6), ("missed", "missed_positives", 6)],
)
def test_flat_results_can_still_exceed_limits(
    history, tmp_path, monkeypatch, capsys, fixture, measure, total
):
    base = history / (fixture + ".json")
    repeat = tmp_path / "repeat.json"
    repeat.write_text(json.dumps(dict(json.loads(base.read_bytes()), rule_revision="repeat")))
    option = "--max-" + measure.replace("_", "-")
    for maximum, expected in [(total - 1, 1), (total, 0), (total + 1, 0)]:
        code, result = run(monkeypatch, capsys, base, repeat, options=[option, str(maximum)])
        assert code == expected
        assert result["schema"] == "replicant-trends-3"
        assert result["trend_verdict"] == "no_regression"
        assert result["verdict"] == ("limits_exceeded" if expected else "no_regression")
        assert result["limits_verdict"] == ("fail" if expected else "pass")
        assert result["limits"] == {"max_" + measure: maximum}
        for i, point in enumerate(result["points"], 1):
            assert point["checks"] == {
                measure: dict(
                    maximum=maximum,
                    observed=total,
                    passed=not expected,
                    consecutive_failures=i if expected else 0,
                    failing_since=1700000000 if expected else None,
                )
            }


def test_limits_track_each_measure_and_reset_after_recovery(history, tmp_path, monkeypatch, capsys):
    repeat = tmp_path / "repeat.json"
    missed = history / "missed.json"
    repeat.write_text(json.dumps(dict(json.loads(missed.read_bytes()), rule_revision="repeat")))
    limits = ["--max-missed-positives", "0", "--max-false-alerts", "6"]
    code, result = run(
        monkeypatch,
        capsys,
        missed,
        history / "noisy.json",
        repeat,
        history / "unchanged.json",
        options=limits,
    )
    assert code == 0 and result["limits_verdict"] == "pass"
    series = [p["checks"] for p in result["points"]]
    assert [p["missed_positives"]["consecutive_failures"] for p in series] == [1, 0, 1, 0]
    assert [p["false_alerts"]["consecutive_failures"] for p in series] == [0, 1, 0, 0]
    assert series[2]["missed_positives"]["failing_since"] == 1700000002


@pytest.mark.parametrize("maximum,limits_verdict", [(6, "pass"), (5, "fail")])
def test_relative_regression_survives_limits_and_expiry(history, maximum, limits_verdict):
    from tools.quality_trends import trends

    points = [["100", str(history / "reference.json")], ["200", str(history / "missed.json")]]
    for age, expected in [(86400, "regression"), (86401, "inconclusive")]:
        result = trends(1337, points, 200 + age, max_days=1, max_missed_positives=maximum)
        assert result["verdict"] == expected
        assert result["trend_verdict"] == "regression"
        assert result["limits_verdict"] == limits_verdict
        assert result["points"][-1]["vs_previous"]["new_misses"] == 6
        assert result["points"][-1]["checks"]["missed_positives"]["observed"] == 6


@pytest.mark.parametrize(("delay", "late"), [(1368, 2), (1369, 0)])
def test_each_revision_checks_positive_delay_without_changing_relative_verdict(
    history, monkeypatch, capsys, delay, late
):
    code, report = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / "unchanged.json",
        options=["--max-delay-seconds", str(delay), "--max-false-alerts", "6"],
    )
    assert code == int(bool(late)) and report["schema"] == "replicant-trends-5"
    assert report["trend_verdict"] == "no_regression"
    assert report["verdict"] == ("limits_exceeded" if late else "no_regression")
    for i, point in enumerate(report["points"], 1):
        assert point["checks"]["false_alerts"]["passed"]
        assert point["checks"]["delay_seconds"] == dict(
            maximum=delay,
            observed=1369,
            evaluated=12,
            exceeded=late,
            passed=not late,
            consecutive_failures=i if late else 0,
            failing_since=1700000000 if late else None,
        )


def revised(history, tmp_path, revision, *, empty=False, repeat=False):
    data = json.loads((history / "reference.json").read_bytes())
    data["rule_revision"] = revision
    if empty:
        data["alerts"] = []
    elif repeat:
        case = next(c for c in specificity._fixture(1337)[1]["cases"] if c["positive"])
        alert = next(
            a for a in data["alerts"] if all(a[k] == case[k] for k in ("src", "dst", "dpt"))
        )
        data["alerts"].append(dict(alert, alert_id="private-value"))
    path = tmp_path / revision
    path.write_text(json.dumps(data))
    return path


def test_repeated_alerts_on_recoveries_and_unmeasured_points_break_streaks(
    history, tmp_path, monkeypatch, capsys
):
    files = [revised(history, tmp_path, str(i), empty=i == 2, repeat=i != 2) for i in range(4)]
    options = ["--max-positive-repeats", "0", "--max-delay-seconds", "1369"]
    code, report = run(monkeypatch, capsys, *files, options=options)
    assert code == 1 and report["limits_verdict"] == "fail"
    checks = [p["checks"]["positive_repeats"] for p in report["points"]]
    assert [c["consecutive_failures"] for c in checks] == [1, 2, 0, 1]
    assert [c["observed"] for c in checks] == [1, 1, None, 1]
    assert checks[2]["passed"] is None and checks[2]["failing_since"] is None
    assert checks[3]["failing_since"] == 1700000003
    assert checks[3]["exceeded"] == 1 and checks[3]["evaluated"] == 12
    assert report["points"][-1]["vs_previous"]["recovered"] == 12
    code, report = run(monkeypatch, capsys, *files, history / "unchanged.json", options=options)
    assert code == 0 and report["limits_verdict"] == "pass"
    assert report["points"][-1]["checks"]["positive_repeats"]["consecutive_failures"] == 0


@pytest.mark.parametrize(
    ("maximum", "verdict", "code"), [(12, "inconclusive", 2), (11, "limits_exceeded", 1)]
)
def test_unmeasured_delay_preserves_count_failures(
    history, tmp_path, monkeypatch, capsys, maximum, verdict, code
):
    files = [revised(history, tmp_path, str(i), empty=True) for i in range(2)]
    actual, d = run(
        monkeypatch,
        capsys,
        *files,
        options=["--max-delay-seconds", "300", "--max-missed-positives", str(maximum)],
    )
    assert actual == code and d["verdict"] == verdict
    assert d["limits_verdict"] == ("inconclusive" if code == 2 else "fail")
    assert d["points"][-1]["checks"]["delay_seconds"]["passed"] is None
    assert d["points"][-1]["checks"]["delay_seconds"]["evaluated"] == 0


def test_regression_and_expiry_keep_positive_checks(history, tmp_path):
    from tools.quality_trends import trends

    empty = revised(history, tmp_path, "empty", empty=True)
    points = [["100", str(history / "reference.json")], ["90000", str(empty)]]
    for now, verdict in [(90000, "regression"), (176401, "inconclusive")]:
        result = trends(1337, points, now, max_days=1, max_gap_seconds=0, max_positive_repeats=0)
        assert result["verdict"] == verdict and result["trend_verdict"] == "regression"
        assert result["limits_verdict"] == "inconclusive" and not result["gap_check"]["passed"]
        assert result["schema"] == "replicant-trends-5"


@pytest.mark.parametrize(
    "option",
    [
        "--max-missed-positives",
        "--max-false-alerts",
        "--max-delay-seconds",
        "--max-positive-repeats",
        "--max-delay-increase",
        "--max-extra-repeats",
    ],
)
def test_invalid_limits_withhold_history(history, monkeypatch, capsys, option):
    for args in [[option, "-1"], [option, "1", option, "2"]]:
        code, report = run(
            monkeypatch,
            capsys,
            history / "reference.json",
            history / "unchanged.json",
            options=args,
        )
        assert code == 2 and "points" not in report and "limits_verdict" not in report


def test_invalid_observation_withholds_limits(history, monkeypatch, capsys):
    code, report = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / "incomplete.json",
        history / "unchanged.json",
        options=["--max-false-alerts", "5"],
    )
    assert code == 2 and report["point"] == 2
    assert "limits_verdict" not in report and "points" not in report


@pytest.mark.parametrize("maximum,status", [(None, 0), (5, 0), (4, 1), (0, 1)])
def test_fresh_recovery_keeps_each_expired_interval(history, monkeypatch, capsys, maximum, status):
    from tools import quality_trends

    # REP-001 medium, seed 1337. Replace once exactly at expiry, then 3 and 5 seconds late.
    start = 1700000000
    lifetime = 86401
    times = [start, start + lifetime, start + 2 * lifetime + 3, start + 3 * lifetime + 8]
    monkeypatch.setattr(quality_trends.time, "time", lambda: times[-1] + 1)
    options = ["--max-days", "1", "--warn-days", "1"]
    if maximum is not None:
        options.extend(["--max-gap-seconds", str(maximum)])
    code, d = run(
        monkeypatch,
        capsys,
        *(history / (name + ".json") for name in ("reference", "missed", "noisy", "unchanged")),
        times=times,
        options=options,
    )
    assert code == status and d["freshness"] == "expiring" and d["trend_verdict"] == "no_regression"
    assert d["freshness_gaps"] == dict(
        total_seconds=8,
        longest_seconds=5,
        intervals=[
            dict(after_point=2, started_at=times[2] - 3, ended_at=times[2], seconds=3),
            dict(after_point=3, started_at=times[3] - 5, ended_at=times[3], seconds=5),
        ],
    )
    assert d["verdict"] == ("gap_exceeded" if status else "no_regression")
    if maximum is None:
        assert "gap_check" not in d and d["schema"] == "replicant-trends-2"
    else:
        assert d["gap_check"] == dict(maximum=maximum, observed=5, passed=not status)
        assert d["schema"] == "replicant-trends-4"


@pytest.mark.parametrize("elapsed", [-1, 0, 1, 100])
def test_expiry_at_review_time_and_open_gaps(history, elapsed):
    from tools.quality_trends import trends

    points = [["100", str(history / "reference.json")], ["200", str(history / "unchanged.json")]]
    expiry = 200 + 86401
    d = trends(1337, points, expiry + elapsed, max_days=1, max_gap_seconds=0)
    assert d["verdict"] == ("inconclusive" if elapsed >= 0 else "no_regression")
    intervals = (
        []
        if elapsed < 0
        else [dict(after_point=2, started_at=expiry, ended_at=None, seconds=elapsed)]
    )
    assert d["freshness_gaps"] == dict(
        intervals=intervals, total_seconds=max(elapsed, 0), longest_seconds=max(elapsed, 0)
    )
    assert d["gap_check"]["passed"] == (elapsed <= 0)


@pytest.mark.parametrize(
    "candidate,verdict", [("missed", "regression"), ("unchanged", "limits_exceeded")]
)
def test_gap_violation_does_not_mask_rule_findings(history, candidate, verdict):
    from tools.quality_trends import trends

    points = [
        ["100", str(history / "reference.json")],
        ["90000", str(history / (candidate + ".json"))],
    ]
    d = trends(1337, points, 90000, max_days=1, max_gap_seconds=0, max_false_alerts=5)
    assert (
        d["verdict"] == verdict and d["limits_verdict"] == "fail" and not d["gap_check"]["passed"]
    )


@pytest.mark.parametrize(
    "opts",
    [
        ["--max-gap-seconds", "0"],
        ["--max-days", "1", "--max-gap-seconds", "-1"],
        ["--max-days", "1", "--max-gap-seconds", "0", "--max-gap-seconds", "9"],
    ],
)
def test_invalid_gap_options_never_disclose_intervals(history, monkeypatch, capsys, opts):
    code, d = run(
        monkeypatch, capsys, history / "reference.json", history / "unchanged.json", options=opts
    )
    assert code == 2 and "points" not in d and "freshness_gaps" not in d


def test_bad_export_withholds_gaps_and_gap_verdict(history, monkeypatch, capsys):
    code, d = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        history / "incomplete.json",
        history / "unchanged.json",
        options=["--max-days", "1", "--max-gap-seconds", "0"],
    )
    assert code == 2 and d["point"] == 2 and "freshness_gaps" not in d and "gap_check" not in d


def shift_alert(history, tmp_path, name, earlier):
    path = revised(history, tmp_path, name)
    data = json.loads(path.read_bytes())
    case = next(c for c in specificity._fixture(1337)[1]["cases"] if c["positive"])
    hit = next(a for a in data["alerts"] if all(a[k] == case[k] for k in ("src", "dst", "dpt")))
    hit["fired_at"] -= earlier
    path.write_text(json.dumps(data))
    return path


@pytest.mark.parametrize(
    ("earlier", "previous", "first"),
    [((10, 5, 0), 5, 10), ((0, 10, 0), 10, 0), ((10, 0, 10), 0, 0)],
)
def test_relative_delay_uses_both_baselines_and_keeps_recovery(
    history, tmp_path, monkeypatch, capsys, earlier, previous, first
):
    files = [shift_alert(history, tmp_path, str(i), seconds) for i, seconds in enumerate(earlier)]
    code, report = run(monkeypatch, capsys, *files, options=["--max-delay-increase", "5"])
    assert code == int(max(first, previous) > 5)
    assert report["schema"] == "replicant-trends-6"
    assert report["relative_limits"] == {"max_delay_increase": 5}
    assert "limits_verdict" not in report
    assert report["trend_verdict"] == report["verdict"]
    latest = report["points"][-1]
    for key, delta in (("vs_previous", previous), ("vs_first", first)):
        assert latest[key]["relative_checks"] == {
            "delay_increase": dict(
                maximum=5, observed=delta, evaluated=12, exceeded=int(delta > 5), passed=delta <= 5
            )
        }
        assert latest[key]["verdict"] == ("regression" if delta > 5 else "no_regression")
    if not code:
        assert report["points"][1]["vs_first"]["verdict"] == "regression"


@pytest.mark.parametrize("maximum", [0, 1])
def test_relative_repeat_threshold_and_absolute_targets_are_independent(
    history, tmp_path, monkeypatch, capsys, maximum
):
    repeated = revised(history, tmp_path, "more", repeat=True)
    code, report = run(
        monkeypatch,
        capsys,
        history / "reference.json",
        repeated,
        options=[
            "--max-extra-repeats",
            str(maximum),
            "--max-positive-repeats",
            "1",
            "--max-delay-increase",
            "0",
        ],
    )
    assert report["limits_verdict"] == "pass"
    assert code == 1 - maximum
    checks = report["points"][-1]["vs_previous"]["relative_checks"]
    assert checks["extra_repeats"] == dict(
        maximum=maximum, observed=1, evaluated=12, exceeded=1 - maximum, passed=bool(maximum)
    )
    assert checks["delay_increase"]["observed"] == 0


@pytest.mark.parametrize(
    ("extra", "status", "verdict"),
    [
        ([], 2, "inconclusive"),
        (["--max-missed-positives", "11"], 1, "limits_exceeded"),
        (["--max-days", "1", "--max-gap-seconds", "0"], 1, "gap_exceeded"),
    ],
)
def test_relative_limits_without_shared_detections_keep_other_findings(
    history, tmp_path, monkeypatch, capsys, extra, status, verdict
):
    monkeypatch.setattr("tools.quality_trends.time.time", lambda: 90000)
    files = [revised(history, tmp_path, str(i), empty=True) for i in range(2)]
    code, report = run(
        monkeypatch,
        capsys,
        *files,
        times=[100, 90000],
        options=["--max-delay-increase", "0", *extra],
    )
    assert code == status and report["verdict"] == verdict
    assert report["trend_verdict"] == "inconclusive"
    assert report["points"][-1]["vs_first"]["relative_checks"]["delay_increase"] == dict(
        maximum=0, observed=None, evaluated=0, exceeded=0, passed=None
    )


def test_relative_no_overlap_does_not_mask_loss_or_expiry(history, tmp_path):
    from tools.quality_trends import trends

    empty = revised(history, tmp_path, "empty", empty=True)
    series = [["100", str(history / "reference.json")], ["200", str(empty)]]
    for now, verdict in [(200, "regression"), (86601, "inconclusive")]:
        report = trends(1337, series, now, max_days=1, max_extra_repeats=0)
        assert report["verdict"] == verdict and report["trend_verdict"] == "regression"
        delta = report["points"][-1]["vs_first"]
        assert delta["new_misses"] == 12
        assert delta["relative_checks"]["extra_repeats"]["passed"] is None
