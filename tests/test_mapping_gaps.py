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
"""Priorities must follow planned signals, measurement axes and observed tuple reuse."""

import json
import sys

import pytest

from replicant.core.orchestrator import Orchestrator


def run(monkeypatch, capsys, *args, code=1):
    from tools.mapping_gaps import main

    def forbidden(*args, **kwargs):
        pytest.fail("must stay offline")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    monkeypatch.setattr(
        sys, "argv", ["mapping_gaps", "--seed", "1337", "--intensity", "low", *args]
    )
    assert main() == code
    output = capsys.readouterr()
    assert not output.err and not any(s in output.out for s in ("private-value", "CEF:", "10.20."))
    data = json.loads(output.out)
    assert data["delivery"] == data["detection"] == "not_run"
    return data


def test_rank_direct_axis_dependency_first_and_keep_gap(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--technique", "REP-014", "--technique", "REP-005")
    assert data["verdict"] == "gaps" and data["gap_count"] == 4
    session, duration = data["priorities"]
    assert session["field"] == "externalId" and session["vendor"] == "checkpoint"
    assert session["axis_techniques"] == ["REP-014"]
    assert duration["field"] == "FTNTFGTduration" and duration["vendor"] == "paloalto"
    assert duration["planned"] == session["planned"] == 400
    assert duration["axis_techniques"] == []
    assert "duration" in duration["guidance"]
    flows = data["flow_checks"]
    assert flows["REP-014"] == dict(
        rows=240, sessions=2, flows=2, status="preserved", first_fault_line=None
    )
    assert flows["REP-005"]["status"] == "collapsed"
    assert flows["REP-005"]["first_fault_line"] is not None


def test_mixed_families_count_gaps_once_and_show_weak_samples(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--technique", "REP-043", "--technique", "REP-009")
    count, sessions = data["priorities"]
    assert sessions["techniques"] == ["REP-043"] and sessions["planned"] == 26
    assert {r["family"]: r["planned"] for r in sessions["affected"]} == {
        "utm:ips": 17,
        "traffic:forward": 9,
    }
    assert data["flow_checks"]["REP-043"]["status"] == "singletons"
    assert count["field"] == "cnt" and count["planned"] == 40


def test_only_unmapped_planned_fields_count(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--technique", "REP-043", "--vendor", "paloalto", code=0)
    assert data["gap_count"] == 0 and data["priorities"] == []
    data = run(monkeypatch, capsys, "--technique", "REP-015")
    assert {item["field"] for item in data["priorities"]} == {"FTNTFGTxid", "FTNTFGTqtype"}
    assert data["gap_count"] == 3 and data["flow_checks"] == {}


def test_corrupted_tuple_with_same_group_count_is_unusable(monkeypatch, capsys):
    render = Orchestrator.render_line

    def corrupt(self, event):
        return render(self, event).replace(" spt=", " ignored=") + " spt=private-value"

    monkeypatch.setattr(Orchestrator, "render_line", corrupt)
    data = run(monkeypatch, capsys, "--technique", "REP-014")
    assert data["flow_checks"]["REP-014"]["status"] == "invalid"
    assert data["flow_checks"]["REP-014"]["first_fault_line"] == 1


def test_incomplete_input_withholds_ranking(monkeypatch, capsys):
    build = Orchestrator.build_plan

    def truncate(self, request):
        plan = build(self, request)
        plan.truncated = True
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", truncate)
    for args in (["--technique", "REP-005"], ["--technique", "private-value"]):
        data = run(monkeypatch, capsys, *args, code=2)
        assert data["verdict"] == "inconclusive" and "priorities" not in data


def test_one_change_inside_session_splits_flow(monkeypatch, capsys):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        plan.events[2].spt = 1000
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    data = run(monkeypatch, capsys, "--technique", "REP-014")
    assert data["flow_checks"]["REP-014"] == dict(
        rows=240, sessions=2, flows=3, status="split", first_fault_line=3
    )


def test_axis_takes_priority_over_traffic_volume(monkeypatch, capsys):
    data = run(
        monkeypatch,
        capsys,
        "--technique",
        "REP-014",
        "--technique",
        "REP-015",
        "--technique",
        "REP-020",
        "--vendor",
        "checkpoint",
    )
    session, xid, query_type = data["priorities"]
    assert session["field"] == "externalId" and session["affected"][0]["axes"] == ["sessions"]
    assert xid["field"] == "FTNTFGTxid" and xid["planned"] > session["planned"]
    assert query_type["field"] == "FTNTFGTqtype"


@pytest.mark.parametrize(
    "tid,minimum,maximum,same,different",
    [
        ("REP-014", 60, None, 238, 0),
        ("REP-005", 0, 5207, 0, 120),
        ("REP-017", 0, 1669, 0, 1),
    ],
)
def test_idle_range_uses_strict_gap_and_both_controls(
    monkeypatch, capsys, tid, minimum, maximum, same, different
):
    data = run(monkeypatch, capsys, "--vendor", "checkpoint", "--technique", tid)
    assert data["gap_count"] == (2 if tid == "REP-017" else 1)
    row = data["idle_checks"][tid]
    assert row["status"] == "feasible"
    assert (row["min_seconds"], row["max_seconds"]) == (minimum, maximum)
    assert (row["same_session"], row["different_session"]) == (same, different)
    assert row["first_fault_line"] is None


def test_idle_no_reuse_or_session_evidence(monkeypatch, capsys):
    data = run(monkeypatch, capsys, "--technique", "REP-043")
    assert data["idle_checks"]["REP-043"]["status"] == "unconstrained"
    assert run(monkeypatch, capsys, "--technique", "REP-015")["idle_checks"] == {}


@pytest.mark.parametrize("mode", ["split", "interleaved", "tie", "conflict", "clock", "missing"])
def test_never_offer_an_unusable_range(monkeypatch, capsys, mode):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        events = plan.events
        group = [e for e in events if e.session_id == events[0].session_id]
        if mode == "split":
            group[1].spt = 1000
        elif mode == "interleaved":
            group[1].session_id = 9999999
            group[1].eventtime = group[0].eventtime + 60
        elif mode in {"tie", "conflict"}:
            group[0].session_id = 9999999
            if mode == "tie":
                group[0].eventtime = group[1].eventtime
                events.sort(key=lambda e: e.eventtime)
        elif mode == "clock":
            events[0].eventtime += 180
        else:
            events[1].session_id = None
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    row = run(monkeypatch, capsys, "--technique", "REP-014")["idle_checks"]["REP-014"]
    assert row["status"] == ("invalid" if mode in {"clock", "missing"} else "impossible")
    assert row["first_fault_line"]
    assert row["min_seconds"] is row["max_seconds"] is None


def test_bad_parsed_time_or_tuple_invalidates_range(monkeypatch, capsys):
    render = Orchestrator.render_line
    for key in ("rt", "spt"):

        def broken(self, event, key=key):
            return render(self, event).replace(f" {key}=", f" {key}=1")

        monkeypatch.setattr(Orchestrator, "render_line", broken)
        row = run(monkeypatch, capsys, "--technique", "REP-005")["idle_checks"]["REP-005"]
        assert row["status"] == "invalid" and row["first_fault_line"] == 1


@pytest.mark.parametrize("interleaved", [True, False])
def test_contiguous_segments_are_required_even_without_within_session_gaps(
    monkeypatch, capsys, interleaved
):
    build = Orchestrator.build_plan

    def change(self, request):
        plan = build(self, request)
        a, b, c = plan.events[:3]
        for other in (b, c):
            other.src, other.spt, other.dst, other.dpt = a.src, a.spt, a.dst, a.dpt
        if interleaved:
            c.session_id = a.session_id
        else:
            b.eventtime = a.eventtime
        return plan

    monkeypatch.setattr(Orchestrator, "build_plan", change)
    row = run(monkeypatch, capsys, "--technique", "REP-005")["idle_checks"]["REP-005"]
    assert row["status"] == "impossible" and row["same_session"] == 0
    assert row["first_fault_line"] == (3 if interleaved else 2)
