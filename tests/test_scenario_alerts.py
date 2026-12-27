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
"""Multi-stage rule regression needs line-bound evidence for both revisions."""

import json
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, scenario, *flags, code=0, vendor="fortigate"):
    from tools import scenario_alerts

    monkeypatch.setattr(Orchestrator, "_emit", lambda *_: pytest.fail("never send"))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scenario_alerts",
            "--scenario",
            scenario,
            "--vendor",
            vendor,
            "--seed",
            "1337",
            *map(str, flags),
        ],
    )
    assert scenario_alerts.main() == code
    out = capsys.readouterr()
    assert not out.err and "private" not in out.out and "10.20." not in out.out
    d = json.loads(out.out)
    assert d["delivery"] == d["detection"] == "not_run"
    return d


@pytest.mark.parametrize("scenario", ["SCEN-004", "SCEN-005"])
@pytest.mark.parametrize("vendor", VENDORS)
def test_exercise_all_profiles(tmp_path, monkeypatch, capsys, scenario, vendor):
    root = tmp_path / "fixture"
    d = run(monkeypatch, capsys, scenario, "--exercise", root, vendor=vendor)
    assert d["verdict"] == "pass" and d["cases"] == {
        "unchanged": "no_regression",
        "missed": "regression",
        "noisy": "regression",
        "mixed": "regression",
        "partial": "regression",
        "incomplete": "inconclusive",
    }
    assert (root / "local.json").is_file()
    assert (root / "telemetry.cef").is_file()
    assert (
        run(monkeypatch, capsys, scenario, "--exercise", root, vendor=vendor, code=2)["verdict"]
        == "inconclusive"
    )


@pytest.fixture
def compare(tmp_path, monkeypatch, capsys):
    def invoke(
        change, code=1, scenario="SCEN-004", strict=False, limit=None, guard=False, groups=False
    ):
        from tools.scenario_check import check

        root = tmp_path / "fixture"
        info = check("fortigate", 1337, root, None, scenario)
        parsed = root / "local.json"
        events = json.loads(parsed.read_bytes())["events"]
        start, end = (events[i]["fields"]["eventtime"] for i in (0, -1))

        def export(revision):
            return dict(
                rule="private-rule",
                rule_revision=revision,
                complete=True,
                parsed_sha256=info["export_sha256"],
                observed_from=start,
                observed_through=end,
                alerts=[],
            )

        old, new = export("private-a"), export("private-b")
        change(old, new, parsed)
        for key, d in (("a", old), ("b", new)):
            (root / key).write_text(json.dumps(d) if isinstance(d, dict) else d)
        flags = ["--require-clean"] if strict else []
        if guard:
            flags.append("--no-new-benign-hits")
        if groups:
            flags.append("--no-new-benign-groups")
        if limit is not None:
            flags.extend(["--max-delay-seconds", limit])
        return run(
            monkeypatch,
            capsys,
            scenario,
            "--parsed",
            parsed,
            "--compare",
            root / "a",
            root / "b",
            *flags,
            code=code,
        )

    return invoke


def add(d, lines):
    d["alerts"].append(
        dict(alert_id=f"private-{len(d['alerts'])}", lines=lines, fired_at=d["observed_through"])
    )


def test_control_substitution_cannot_hide_in_equal_totals(compare):
    def change(a, b, p):
        add(a, [1, 446])
        add(b, [446, 1])
        add(a, [10])
        add(b, [86])

    d = compare(change)
    assert d["baseline"]["false_alerts"] == d["candidate"]["false_alerts"] == 1
    assert d["candidate"]["false_by_stage"] == {"REP-054": 0, "REP-005": 1}
    assert d["regressions"] == ["false_alerts/REP-005"]


def test_history_alone_is_not_current_egress(compare):
    def change(a, b, p):
        add(a, [1, 446])
        add(b, [1, 87])
        add(b, [1, 446, 10])

    d = compare(change)
    assert d["candidate"]["missed"] and d["candidate"]["mixed"] == d["candidate"]["partial"] == 1
    assert not d["candidate"]["false_alerts"]


def test_path_requires_each_leg_and_all_stages(compare):
    def change(a, b, p):
        # Select the nine positive path rows by excluding the administrator star.
        from tools.scenario_alerts import _plan

        plan = _plan("SCEN-005", 1337)
        path = [
            n for n, e in enumerate(plan.events, 1) if 216 <= n <= 231 and e.control == "positive"
        ]
        assert len(path) == 9
        add(a, [1, *path, 234])
        add(b, [1, *path[:-1], 234])
        add(b, [*path, 234])
        add(b, [1, *path])

    d = compare(change, scenario="SCEN-005")
    assert d["baseline"]["chain_alerts"] == 1 and d["candidate"]["partial"] == 3


def test_extra_true_repeats_are_visible(compare):
    def change(a, b, p):
        for export in (a, b, b):
            add(export, [1, 446])

    d = compare(change)
    assert d["regressions"] == ["repeats"]


@pytest.mark.parametrize("strict", [False, True])
def test_absolute_requirement_on_shared_miss(compare, strict):
    d = compare(lambda *args: None, strict=strict, code=int(strict))
    assert d["candidate"]["missed"] and not d["candidate"]["clean"]
    assert (d["verdict"] == "regression") == strict


@pytest.mark.parametrize(
    "fault",
    [
        "duplicate-id",
        "duplicate-line",
        "bad-line",
        "bool",
        "early",
        "future",
        "short",
        "window",
        "incomplete",
        "different-rule",
        "same-revision",
        "hash",
        "duplicate-key",
        "parser",
    ],
)
def test_unusable_exports_withhold_metrics(compare, fault):
    def change(a, b, p):
        add(a, [1, 446])
        add(b, [1, 446])
        row = b["alerts"][0]
        if fault == "duplicate-id":
            b["alerts"].append(row)
        if fault == "duplicate-line":
            row["lines"].append(1)
        if fault == "bad-line":
            row["lines"].append(566)
        if fault == "bool":
            row["lines"] = [True]
        if fault == "early":
            row["fired_at"] = b["observed_from"]
        if fault == "future":
            row["fired_at"] += 1
        if fault == "short":
            a["observed_from"] += 1
            b["observed_from"] += 1
        if fault == "window":
            a["observed_from"] -= 1
        if fault == "incomplete":
            b["complete"] = False
        if fault == "different-rule":
            b["rule"] = "different"
        if fault == "same-revision":
            b["rule_revision"] = a["rule_revision"]
        if fault == "hash":
            a["parsed_sha256"] = "0" * 64
        if fault == "duplicate-key":
            raw = p.read_text()
            p.write_text('{"complete":true,' + raw[1:])
        if fault == "parser":
            import hashlib

            parsed = json.loads(p.read_bytes())
            parsed["events"][-1]["fields"]["src"] = "private-value"
            p.write_text(json.dumps(parsed))
            a["parsed_sha256"] = b["parsed_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()

    d = compare(change, code=2)
    assert d["verdict"] == "inconclusive" and "candidate" not in d and "baseline" not in d


@pytest.mark.parametrize(("limit", "code"), [(None, 0), (10, 0), (9, 1), (0, 1)])
def test_delay_uses_first_complete_chain_on_common_clock(compare, limit, code):
    def change(a, b, p):
        for export, offsets in ((a, [30, 0]), (b, [50, 10])):
            for offset in offsets:
                add(export, [446, 1])
                export["alerts"][-1]["fired_at"] = 1752625875 + offset
            # An earlier partial or mixed alert cannot earn a faster time.
            for lines in ([1], [1, 10, 446]):
                add(export, lines)
                export["alerts"][-1]["fired_at"] = 1752625875

    d = compare(change, code=code, limit=limit)
    assert d["chain_ready_at"] == 1752625875
    assert d["baseline"]["delay_seconds"] == 0
    assert d["candidate"]["first_chain_at"] == 1752625885
    assert d["candidate"]["delay_seconds"] == d["delay_delta_seconds"] == 10
    assert d["max_delay_seconds"] == limit
    assert d["regressions"] == (["max_delay_seconds"] if code else [])


def test_later_cited_transfer_does_not_restart_clock(compare):
    def change(a, b, p):
        add(a, [1, 446])
        add(b, [83, 564])

    d = compare(change, limit=5257, strict=True)
    assert d["candidate"]["clean"] and d["candidate"]["delay_seconds"] == 5258
    assert d["delay_delta_seconds"] == 0
    assert d["regressions"] == ["max_delay_seconds"]


@pytest.mark.parametrize("limit", [-1, 5259])
def test_invalid_budget_or_short_observation_withholds_delay(compare, limit):
    d = compare(lambda *args: None, limit=limit, code=2)
    assert d["verdict"] == "inconclusive" and "baseline" not in d


def test_missed_alert_never_satisfies_budget(compare):
    d = compare(lambda *args: None, limit=0)
    assert d["candidate"]["delay_seconds"] is d["delay_delta_seconds"] is None
    assert d["regressions"] == ["max_delay_seconds"]


def test_first_possible_full_path_and_recovery(compare):
    def change(a, b, p):
        from tools.scenario_alerts import _plan, _streams

        groups, _ = _streams(_plan("SCEN-005", 1337))
        add(b, [1, *groups[1], 234])
        b["alerts"][0]["fired_at"] = 1752640885

    d = compare(change, scenario="SCEN-005", limit=0, code=0)
    assert d["chain_ready_at"] == 1752640885
    assert d["candidate"]["delay_seconds"] == 0
    assert d["baseline"]["first_chain_at"] is d["delay_delta_seconds"] is None


@pytest.mark.parametrize("limits", [[0], [0, 1]])
def test_budget_cannot_change_the_exercise(tmp_path, monkeypatch, capsys, limits):
    root = tmp_path / "fixture"
    flags = [arg for value in limits for arg in ("--max-delay-seconds", value)]
    run(monkeypatch, capsys, "SCEN-004", "--exercise", root, *flags, code=2)
    assert not root.exists()


def test_workflow_exercises_both():
    steps = yaml.safe_load(
        (Path(__file__).parents[1] / ".github/workflows/offline-regression.yml").read_text()
    )["jobs"]["regression"]["steps"]
    # Additional comparisons can call the same CLI in their own workflow steps.
    required = ("tools.scenario_alerts", "SCEN-004", "SCEN-005", "--exercise", "--seed 1337")
    assert any(
        "if" not in step
        and not step.get("continue-on-error")
        and all(token in step.get("run", "") for token in required)
        for step in steps
    )


@pytest.mark.parametrize(
    "scenario,stage,left,right",
    [("SCEN-004", "REP-054", 10, 12), ("SCEN-005", "REP-018", 217, 220)],
)
@pytest.mark.parametrize("guard", [False, True])
@pytest.mark.parametrize("mixed", [False, True])
def test_moved_support_within_stage(compare, scenario, stage, left, right, guard, mixed):
    def move(a, b, p):
        add(a, [left, 1] if mixed else [left])
        add(b, [1, right] if mixed else [right])

    report = compare(move, scenario=scenario, guard=guard, code=int(guard))
    assert report["baseline"]["false_by_stage"] == report["candidate"]["false_by_stage"]
    assert report["regressions"] == (["new_benign_hits"] if guard else [])
    assert report["no_new_benign_hits"] is guard
    kind = "mixed" if mixed else "false_alerts"
    assert report["benign_support"] == [
        dict(line=left, stage=stage, kind=kind, baseline=1, candidate=0, delta=-1),
        dict(line=right, stage=stage, kind=kind, baseline=0, candidate=1, delta=1),
    ]


def test_repeat_counts_do_not_cancel_and_each_line_has_its_stage(compare):
    def transfer(a, b, p):
        for rev in (a, b):
            add(rev, [10, 86] if rev is a else [86, 10])
        add(a, [10])
        add(b, [12])

    result = compare(transfer, guard=True)
    assert result["regressions"] == ["new_benign_hits"]
    assert [(r["line"], r["stage"], r["delta"]) for r in result["benign_support"]] == [
        (10, "REP-054", -1),
        (12, "REP-054", 1),
        (86, "REP-005", 0),
    ]


def test_reduced_support_and_reordered_alerts_pass(compare):
    def reduce(a, b, p):
        add(a, [1, 10])
        add(a, [10])
        add(a, [12])
        add(b, [12])
        add(b, [10, 1])

    report = compare(reduce, guard=True, code=0)
    assert [(r["line"], r["kind"], r["delta"]) for r in report["benign_support"]] == [
        (10, "false_alerts", -1),
        (10, "mixed", 0),
        (12, "false_alerts", 0),
    ]


def test_incomplete_revision_cannot_report_line_counts(compare):
    def incomplete(a, b, p):
        add(a, [10])
        add(b, [12])
        b["complete"] = False

    assert "benign_support" not in compare(incomplete, guard=True, code=2)


def test_no_benign_guard_on_exercise(tmp_path, monkeypatch, capsys):
    root = tmp_path / "new"
    run(monkeypatch, capsys, "SCEN-004", "--exercise", root, "--no-new-benign-hits", code=2)
    assert not root.exists()


@pytest.mark.parametrize("groups", [False, True])
@pytest.mark.parametrize(
    "scenario,lines", [("SCEN-004", (10, 12, 13, 14)), ("SCEN-005", (217, 220, 221, 224))]
)
def test_same_line_counts_can_hide_new_benign_groups(compare, scenario, lines, groups):
    first, second, third, fourth = lines

    def regroup(a, b, p):
        add(a, [first, second])
        add(a, [third, fourth])
        add(b, [third, first])
        add(b, [fourth, second])

    result = compare(regroup, scenario=scenario, guard=True, groups=groups, code=int(groups))
    assert result["baseline"] == result["candidate"]
    assert all(row["delta"] == 0 for row in result["benign_support"])
    assert result["regressions"] == (["new_benign_groups"] if groups else [])
    assert result["no_new_benign_groups"] is groups
    assert [(row["benign_lines"], row["delta"]) for row in result["benign_groups"]] == [
        ([first, second], -1),
        ([first, third], 1),
        ([second, fourth], 1),
        ([third, fourth], -1),
    ]
    assert all(
        r["kind"] == "false_alerts" and r["other_lines"] == [] for r in result["benign_groups"]
    )


def test_mixed_alert_partners_and_multiplicity_matter(compare):
    def regroup(a, b, p):
        for rev in (a, b):
            add(rev, [1, 10])
            add(rev, [10, 2])
        add(a, [10, 1])
        add(b, [2, 10])

    result = compare(regroup, guard=True, groups=True)
    assert result["regressions"] == ["new_benign_groups"]
    assert result["benign_groups"] == [
        dict(kind="mixed", benign_lines=[10], other_lines=[1], baseline=2, candidate=1, delta=-1),
        dict(kind="mixed", benign_lines=[10], other_lines=[2], baseline=1, candidate=2, delta=1),
    ]


def test_group_order_ids_and_removals_are_not_regressions(compare):
    def reduce(a, b, p):
        add(a, [1, 10])
        add(a, [12, 86])
        add(a, [12, 86])
        add(b, [86, 12])
        add(b, [10, 1])
        add(a, [1, 446])
        add(b, [2, 448])

    result = compare(reduce, guard=True, groups=True, code=0)
    assert result["benign_groups"] == [
        dict(
            kind="false_alerts",
            benign_lines=[12, 86],
            other_lines=[],
            baseline=2,
            candidate=1,
            delta=-1,
        )
    ]


def test_group_guard_withholds_incomplete_export(compare):
    def incomplete(a, b, p):
        add(a, [10, 12])
        add(b, [12, 12])

    result = compare(incomplete, groups=True, code=2)
    assert "benign_groups" not in result and "baseline" not in result


def test_group_guard_requires_comparison(tmp_path, monkeypatch, capsys):
    root = tmp_path / "fixture"
    run(monkeypatch, capsys, "SCEN-005", "--exercise", root, "--no-new-benign-groups", code=2)
    assert not root.exists()
