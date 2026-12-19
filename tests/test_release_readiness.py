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
"""Verify the offline release review with independent, deliberately faulty observations."""

import json
import sys
import time
from argparse import Namespace
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from tools import specificity


@pytest.fixture(scope="module")
def benchmark(tmp_path_factory):
    root = tmp_path_factory.mktemp("rules")
    data, truth, expected = specificity._fixture(1337)
    (root / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(root, data, truth, expected)
    return root


@pytest.fixture
def packet(tmp_path, benchmark):
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(manifest_dir=str(tmp_path)))
    result = orch.validate(
        RunRequest(technique_id="REP-001", intensity="medium", seed=1337, no_send=True)
    )
    pack = Path(result.evidence_path)
    source = pack / "telemetry.cef"
    events = []
    for i, line in enumerate(source.read_text().splitlines(), 1):
        r = parse_cef_line(line)
        fields = dict(
            src=r["src"],
            dst=r["dst"],
            dpt=int(r["dpt"]),
            proto=int(r["proto"]),
            out_bytes=int(r["out"]),
            eventtime=int(r["FTNTFGTeventtime"]),
        )
        events.append(dict(line=i, fields=fields))
    assert len(events) == 486
    for name, revision in (("before", "v1"), ("after", "replicant local CEF")):
        (tmp_path / name).write_text(
            json.dumps(
                dict(
                    parser="example",
                    parser_revision=revision,
                    telemetry_sha256=file_digest(source),
                    complete=True,
                    events=events,
                )
            )
        )
    return pack, benchmark


def run(packet, monkeypatch, capsys, *, rule="unchanged", age=0, parser=True, limit=6, extra=()):
    from tools import release_readiness

    pack, bench = packet
    now = int(time.time())
    args = ["release_readiness", str(pack)]
    if parser:
        args.extend(
            ["--parser", str(pack.parent.parent / "before"), str(pack.parent.parent / "after")]
        )
    if rule:
        args.extend(["--rules", str(bench / "reference.json"), str(bench / (rule + ".json"))])
    if age is not None:
        args.extend(["--observed-at", str(now - age)])
    if limit is not None:
        args.extend(["--max-false-alerts", str(limit)])
    monkeypatch.setattr(time, "time", lambda: now)
    monkeypatch.setattr(sys, "argv", [*args, *extra])
    capsys.readouterr()
    code = release_readiness.main()
    output = capsys.readouterr()
    assert not output.err
    assert not any(s in output.out for s in ("10.20.", "private-value", "203.0.113.", str(pack)))
    report = json.loads(output.out)
    assert report["detection"] == report["delivery"] == "not_run"
    return code, report


def test_full_review_is_bounded_to_the_two_synthetic_inputs(packet, monkeypatch, capsys):
    code, report = run(packet, monkeypatch, capsys, age=30 * 86400)
    assert code == 0 and report["verdict"] == "offline_pass"
    assert not report["failed"] and not report["untested"]
    assert report["plan"]["run"] == packet[0].name
    assert report["parser"]["matched"] == 486
    assert report["parser"]["regression"] is False
    assert report["parser"]["telemetry_sha256"] != report["rules"]["telemetry_sha256"]
    assert report["rules"]["positive_cases"] == 12 and report["rules"]["missed_positives"] == 0
    assert "positive_checks" not in report["rules"]
    assert report["limits"] == {"missed_positives": 0, "false_alerts": 6}
    assert report["rules"]["false_alerts"] == 6
    assert report["rules"]["false_alerts_by_role"]["scheduled_service"] == 6
    assert report["rules"]["baseline_revision"] != report["rules"]["candidate_revision"]


@pytest.mark.parametrize(
    ("rule", "missed", "noise"), [("missed", 6, 6), ("noisy", 0, 12), ("unchanged", 0, 6)]
)
def test_absolute_and_relative_failures(packet, monkeypatch, capsys, rule, missed, noise):
    code, report = run(packet, monkeypatch, capsys, rule=rule, limit=None)
    assert code == 1 and report["verdict"] == "blocked"
    assert report["rules"]["missed_positives"] == missed
    assert report["rules"]["false_alerts"] == noise
    assert "false_alerts" in report["failed"]
    assert ("missed_positives" in report["failed"]) == bool(missed)
    assert ("rule_regression" in report["failed"]) == (rule != "unchanged")
    if rule != "unchanged":
        code, report = run(
            packet, monkeypatch, capsys, rule=rule, limit=12, extra=("--max-missed-positives", "12")
        )
        assert code == 1 and report["failed"] == ["rule_regression"]


@pytest.mark.parametrize(("delay", "code", "late"), [(1368, 1, 2), (1369, 0, 0)])
def test_candidate_delay_boundary(packet, monkeypatch, capsys, delay, code, late):
    actual, report = run(
        packet,
        monkeypatch,
        capsys,
        extra=("--max-delay-seconds", str(delay), "--max-positive-repeats", "0"),
    )
    assert actual == code
    assert report["failed"] == (["delay_seconds"] if late else [])
    assert report["rules"]["regression"] is False
    assert report["limits"]["delay_seconds"] == delay
    assert report["rules"]["positive_checks"] == {
        "delay_seconds": dict(
            maximum=delay, observed=1369, evaluated=12, exceeded=late, passed=not late
        ),
        "positive_repeats": dict(maximum=0, observed=0, evaluated=12, exceeded=0, passed=True),
    }


def test_repeats_on_recovered_positive_block_with_incomplete_parser(
    packet, tmp_path, monkeypatch, capsys
):
    pack, bench = packet
    case = next(c for c in specificity._fixture(1337)[1]["cases"] if c["positive"])
    for name in ("reference", "unchanged"):
        data = json.loads((bench / f"{name}.json").read_bytes())
        alerts = data["alerts"]
        hit = next(a for a in alerts if all(a[k] == case[k] for k in ("src", "dst", "dpt")))
        if name == "reference":
            alerts.remove(hit)
        else:
            alerts.append(dict(hit, alert_id="private-value"))
        (tmp_path / f"{name}.json").write_text(json.dumps(data))
    code, report = run(
        (pack, tmp_path), monkeypatch, capsys, parser=False, extra=("--max-positive-repeats", "0")
    )
    assert code == 1 and report["failed"] == ["positive_repeats"]
    assert "parser" in report["untested"]
    assert report["rules"]["positive_checks"] == {
        "positive_repeats": dict(maximum=0, observed=1, evaluated=12, exceeded=1, passed=False)
    }


@pytest.mark.parametrize("allowed", [0, 12])
def test_untested_delay_preserves_known_failures(packet, tmp_path, monkeypatch, capsys, allowed):
    pack, bench = packet
    for name in ("reference", "unchanged"):
        data = json.loads((bench / f"{name}.json").read_bytes())
        data["alerts"] = []
        (tmp_path / f"{name}.json").write_text(json.dumps(data))
    code, report = run(
        (pack, tmp_path),
        monkeypatch,
        capsys,
        extra=("--max-delay-seconds", "0", "--max-missed-positives", str(allowed)),
    )
    assert code == (2 if allowed else 1)
    assert report["failed"] == ([] if allowed else ["missed_positives"])
    assert "delay_seconds" in report["untested"]
    assert report["rules"]["missed_positives"] == 12
    assert report["rules"]["positive_checks"]["delay_seconds"] == dict(
        maximum=0, observed=None, evaluated=0, exceeded=0, passed=None
    )


def test_rule_regression_is_independent_of_delay_and_repeat_limits(packet, monkeypatch, capsys):
    code, report = run(
        packet,
        monkeypatch,
        capsys,
        rule="missed",
        extra=("--max-delay-seconds", "2000", "--max-missed-positives", "12"),
    )
    assert code == 1 and report["failed"] == ["rule_regression"]
    assert report["rules"]["positive_checks"]["delay_seconds"]["evaluated"] == 6


def edit(path, update):
    data = json.loads(path.read_bytes())
    update(data)
    path.write_text(json.dumps(data))


@pytest.mark.parametrize("fault", ["missing", "duplicate", "changed", "both", "recovered"])
def test_parser_faults_do_not_cancel_out(packet, tmp_path, monkeypatch, capsys, fault):
    def damage(data):
        rows = data["events"]
        if fault == "missing":
            rows.pop()
        elif fault == "duplicate":
            rows.append(rows[-1])
        else:
            rows[-1]["fields"]["src"] = "private-value"

    if fault in ("both", "recovered"):
        edit(tmp_path / "before", damage)
    if fault != "recovered":
        edit(tmp_path / "after", damage)
    code, report = run(packet, monkeypatch, capsys)
    if fault == "recovered":
        assert code == 0 and report["parser"]["regression"] is False
    else:
        assert code == 1 and "parser" in report["failed"]
        assert report["parser"]["regression"] is (fault != "both")
        if fault == "both":
            assert report["parser"]["change_counts"]["persistent"] == 1
            assert "parser_regression" not in report["untested"]
        assert report["parser"]["matched"] == 485


@pytest.mark.parametrize(
    "fault",
    [
        "same_revision",
        "digest",
        "parser_scope",
        "partial",
        "ambiguous",
        "rules",
        "omitted",
        "unmeasured",
        "seed",
        "age",
        "future",
        "undated",
        "pack",
        "components",
    ],
)
def test_gaps_never_pass(packet, tmp_path, monkeypatch, capsys, fault):
    pack, _ = packet
    opts = {}
    if fault in ("same_revision", "digest", "parser_scope", "partial"):
        update = {
            "same_revision": dict(parser_revision="v1"),
            "digest": dict(telemetry_sha256="0" * 64),
            "parser_scope": dict(parser_revision="v3"),
            "partial": dict(complete=False),
        }[fault]
        edit(tmp_path / "after", lambda data: data.update(update))
    elif fault == "ambiguous":
        path = tmp_path / "before"
        path.write_text('{"events":"private-value",' + path.read_text()[1:])
    elif fault == "rules":
        opts["rule"] = "incomplete"
    elif fault == "omitted":
        opts.update(parser=False, rule=None)
    elif fault == "unmeasured":
        opts["extra"] = ("--require-check", "never-measured")
    elif fault == "seed":
        opts["extra"] = ("--seed", "7")
    elif fault in ("age", "future", "undated"):
        opts["age"] = {"age": 30 * 86400 + 1, "future": -1, "undated": None}[fault]
    elif fault == "pack":
        (pack / "REPORT.md").write_text("private-value")
    else:
        edit(pack / "replay.json", lambda d: d["component_sha256"].update(renderer="0" * 64))
    code, report = run(packet, monkeypatch, capsys, **opts)
    assert code == 2 and report["verdict"] == "inconclusive" and report["untested"]
    if fault in ("components", "pack"):
        assert report["plan"]["stale"] and "parser" in report["untested"]
        assert report["rules"]["positive_cases"] == 12


def test_known_failures_remain_visible_with_missing_checks(packet, monkeypatch, capsys):
    code, report = run(packet, monkeypatch, capsys, parser=False, rule="missed")
    assert code == 1 and "missed_positives" in report["failed"]
    assert "parser" in report["untested"]


@pytest.mark.parametrize(
    "args",
    [
        ("--max-delay-seconds", "-1"),
        ("--max-positive-repeats", "-1"),
        ("--max-delay-seconds", "0", "--max-delay-seconds", "1369"),
        ("--max-positive-repeats", "0", "--max-positive-repeats", "1"),
        ("--max-days", "0"),
        ("--max-missed-positives", "-1"),
        ("--max-false-alerts", "-1"),
        ("--seed", "4294967296"),
    ],
)
def test_invalid_policy_is_not_a_pass(packet, monkeypatch, capsys, args):
    code, report = run(packet, monkeypatch, capsys, extra=args)
    assert code == 2 and "policy" in report["untested"]


def test_removed_control_measurement_stays_untested_after_rehash(packet, monkeypatch, capsys):
    pack, _ = packet
    path = pack / "result.json"

    def omit(data):
        data["checks"] = [c for c in data["checks"] if c["id"] != "control-separated"]

    edit(path, omit)
    edit(
        pack / "replay.json",
        lambda d: d["artifact_sha256"].update({"result.json": file_digest(path)}),
    )
    code, report = run(packet, monkeypatch, capsys)
    assert code == 2 and report["plan"]["checks"]["control-separated"] == "not_run"
    assert "check:control-separated" in report["untested"]


def test_new_export_cannot_renew_an_expired_pack(packet, monkeypatch, capsys):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now + 31 * 86400)
    code, report = run(packet, monkeypatch, capsys)
    assert code == 2 and report["plan"]["stale"] == ["age"]
    assert "parser" in report["untested"] and report["rules"]["positive_cases"] == 12


def test_equal_parser_totals_can_hide_new_and_recovered_fields(
    packet, tmp_path, monkeypatch, capsys
):
    for name, line in [("before", 1), ("after", 3)]:
        path = tmp_path / name
        data = json.loads(path.read_bytes())
        data["events"][line - 1]["fields"]["src"] = "private-value"
        data["events"][4]["fields"].pop("dpt")
        data["events"].reverse()
        path.write_text(json.dumps(data))
    code, report = run(packet, monkeypatch, capsys)
    assert code == 1 and report["failed"] == ["parser"] and not report["untested"]
    parser = report["parser"]
    assert parser["matched"] == parser["baseline_matched"] == 484
    assert parser["regression"] is True
    assert parser["change_counts"] == dict(newly_broken=1, recovered=1, persistent=1, unassessed=0)
    assert parser["first_changes"]["newly_broken"] == dict(
        line=3, field="src", before="pass", after="changed"
    )
    assert parser["first_changes"]["recovered"]["line"] == 1
    assert parser["first_changes"]["persistent"]["line"] == 5
    assert "unassessed" not in parser["first_changes"]
    assert report["expires_at"] is None


def test_missing_row_withholds_field_recovery(packet, tmp_path, monkeypatch, capsys):
    edit(tmp_path / "before", lambda d: d["events"][0]["fields"].pop("dpt"))
    edit(tmp_path / "after", lambda d: d["events"].pop(0))
    code, report = run(packet, monkeypatch, capsys)
    assert code == 1
    parser = report["parser"]
    assert parser["change_counts"] == dict(newly_broken=1, recovered=0, persistent=0, unassessed=1)
    assert parser["first_changes"]["newly_broken"]["field"] == "row"
    assert parser["first_changes"]["unassessed"] == dict(
        line=1, field="dpt", before="missing", after="unassessed"
    )


def test_oldest_export_sets_first_stale_second_in_either_order(packet, monkeypatch, capsys):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    for age, second in [(86400, 0), (0, 86400)]:
        code, report = run(
            packet, monkeypatch, capsys, age=age, extra=("--observed-at", str(now - second))
        )
        assert code == 0 and report["observed_at"] == now - 86400
        assert report["expires_at"] == now + 29 * 86400 + 1
        assert report["expires_first"] == ["exports"]


@pytest.mark.parametrize("age", [30 * 86400 + 1, -1, None])
def test_later_option_cannot_hide_bad_time(packet, monkeypatch, capsys, age):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    timestamp = now - age if age is not None else 0
    code, report = run(
        packet,
        monkeypatch,
        capsys,
        age=None,
        extra=("--observed-at", str(timestamp), "--observed-at", str(now)),
    )
    assert code == 2 and "freshness" in report["untested"]
    assert report["expires_at"] is None and not report["expires_first"]
    assert "parser" not in report and "rules" not in report


def test_plan_deadline_cannot_be_renewed_by_exports(packet, monkeypatch, capsys):
    code, report = run(packet, monkeypatch, capsys)
    assert code == 0
    ended = report["plan"]["ended"]
    monkeypatch.setattr(time, "time", lambda: ended)
    code, report = run(packet, monkeypatch, capsys)
    assert code == 0 and report["expires_first"] == ["plan", "exports"]
    deadline = ended + 30 * 86400 + 1
    monkeypatch.setattr(time, "time", lambda: deadline - 1)
    code, report = run(packet, monkeypatch, capsys)
    assert code == 0 and report["expires_at"] == deadline and report["expires_first"] == ["plan"]
    monkeypatch.setattr(time, "time", lambda: deadline)
    code, report = run(packet, monkeypatch, capsys)
    assert code == 2 and report["expires_at"] is None and report["plan"]["stale"] == ["age"]


def test_previous_observation_namespace(packet):
    from tools.release_readiness import review

    pack, bench = packet
    now = int(time.time())
    args = Namespace(
        pack=pack,
        seed=1337,
        observed_at=now,
        max_days=30,
        require_check=[],
        max_missed_positives=0,
        max_false_alerts=6,
        parser=[pack.parent.parent / "before", pack.parent.parent / "after"],
        rules=[bench / "reference.json", bench / "unchanged.json"],
    )
    scalar = review(args, now)
    args.observed_at = [now]
    assert scalar["verdict"] == "offline_pass" and review(args, now) == scalar


def clocks(now, ages):
    return (
        "--parser-observed-at",
        str(now - ages[0]),
        str(now - ages[1]),
        "--rules-observed-at",
        str(now - ages[2]),
        str(now - ages[3]),
    )


@pytest.mark.parametrize(
    "index,name",
    list(enumerate(["parser_baseline", "parser_candidate", "rules_baseline", "rules_candidate"])),
)
def test_individual_export_deadline_is_inclusive(packet, monkeypatch, capsys, index, name):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    ages = [0] * 4
    ages[index] = 30 * 86400
    code, data = run(packet, monkeypatch, capsys, age=None, extra=clocks(now, ages))
    assert code == 0 and data["schema"] == "replicant-readiness-2"
    assert data["expires_first"] == [name] and data["expires_at"] == now + 1
    assert data["export_freshness"][name] == dict(
        observed_at=now - ages[index], expires_at=now + 1, status="current"
    )
    monkeypatch.setattr(time, "time", lambda: now + 1)
    code, data = run(packet, monkeypatch, capsys, age=None, extra=clocks(now, ages))
    assert code == 2 and data["expires_at"] is None and not data["expires_first"]
    assert data["export_freshness"][name]["status"] == "stale"
    assert ("rules" in data) == (index < 2)
    assert ("parser" in data) == (index >= 2)
    assert name in data["untested"]


@pytest.mark.parametrize("side", ["parser", "rules"])
@pytest.mark.parametrize("bad", ["missing", "future", "zero"])
def test_invalid_clock_only_withholds_its_pair(packet, monkeypatch, capsys, side, bad):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    args = []
    for name in ("parser", "rules"):
        if name == side and bad == "missing":
            continue
        stamp = now if name != side else (now + 1 if bad == "future" else 0)
        args.extend(["--" + name + "-observed-at", str(now), str(stamp)])
    code, data = run(packet, monkeypatch, capsys, age=None, extra=args)
    assert code == 2 and side not in data and ("rules" if side == "parser" else "parser") in data
    row = data["export_freshness"][side + "_candidate"]
    assert row["status"] == ("missing" if bad == "missing" else "invalid")
    assert row["expires_at"] is None and data["observed_at"] is None


def test_tied_export_deadlines_and_independent_failures(packet, monkeypatch, capsys):
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now)
    code, data = run(packet, monkeypatch, capsys, age=None, extra=clocks(now, [75, 0, 0, 75]))
    assert code == 0 and data["observed_at"] == now - 75
    assert data["expires_first"] == ["parser_baseline", "rules_candidate"]
    code, data = run(
        packet,
        monkeypatch,
        capsys,
        age=None,
        rule="missed",
        extra=clocks(now, [31 * 86400, 0, 0, 0]),
    )
    assert (
        code == 1 and "rule_regression" in data["failed"] and "parser_baseline" in data["untested"]
    )


@pytest.mark.parametrize(
    "flags",
    [
        ("--max-days", "1", "--max-days", "30"),
        ("--max-false-alerts", "7"),
        ("--max-missed-positives", "1", "--max-missed-positives", "2"),
        ("--seed", "42", "--seed", "1337"),
        ("--parser", "a", "b"),
        ("--rules", "a", "b"),
        ("--parser-observed-at", "1", "2"),
        ("--rules-observed-at", "1", "2"),
    ],
)
def test_ambiguous_release_inputs_cannot_pass(packet, monkeypatch, capsys, flags):
    code, data = run(packet, monkeypatch, capsys, extra=flags)
    assert code == 2 and "policy" in data["untested"]
    assert "parser" not in data and "rules" not in data
