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
"""Test opaque parser session labels against original source line membership."""

import json
import sys
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from tools import parser_check


def pack(root, vendor="fortigate", technique="REP-014"):
    orch = Orchestrator(
        load_catalog(TECHNIQUE_CATALOG), Settings(vendor=vendor, manifest_dir=str(root))
    )
    result = orch.validate(
        RunRequest(technique_id=technique, seed=1337, intensity="low", no_send=True)
    )
    return Path(result.evidence_path)


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
@pytest.mark.parametrize(
    ("technique", "sessions"), [("REP-005", 160), ("REP-014", 2), ("REP-017", 380)]
)
def test_session_membership_on_native_profiles(tmp_path, vendor, technique, sessions):
    source = pack(tmp_path, vendor, technique)
    report = parser_check.check(source, None, sessions=True)
    assert report["network_verdict"] == "pass"
    assert report["native_session_id"] == "not_established"
    assert report["delivery"] == report["detection"] == "not_run"
    details = report["session_review"]
    assert details["planned_sessions"] == sessions
    if vendor == "checkpoint":
        assert report["verdict"] == "fail"
        assert details["missing_ids"] == report["matched"]
        assert details["separation"] == "unassessed"
        assert "observed_groups" not in details
    else:
        assert report["verdict"] == details["separation"] == "pass"
        assert details["observed_groups"] == sessions
        assert details["continuity"] == ("pass" if technique == "REP-014" else "not_exercised")


def test_paloalto_requires_session_label(tmp_path, monkeypatch):
    source = pack(tmp_path, "paloalto")

    def mislabeled(line):
        return dict(parse_cef_line(line), cn1Label="Sequence")

    monkeypatch.setattr(parser_check, "parse_cef_line", mislabeled)
    report = parser_check.check(source, None, sessions=True)
    assert report["verdict"] == "fail"
    assert report["session_review"]["missing_ids"] == 240


@pytest.fixture
def fixture(tmp_path):
    source = pack(tmp_path)
    cef = source / "telemetry.cef"
    rows = []
    for n, text in enumerate(cef.read_text().splitlines(), 1):
        r = parse_cef_line(text)
        fields = dict(
            src=r["src"],
            dst=r["dst"],
            spt=int(r["spt"]),
            dpt=int(r["dpt"]),
            proto=int(r["proto"]),
            eventtime=int(r["FTNTFGTeventtime"]),
            session_id="private-group-" + r["externalId"],
        )
        rows.append(dict(line=n, fields=fields))
    return source, dict(
        complete=True,
        parser="fixture",
        parser_revision="v2",
        telemetry_sha256=file_digest(cef),
        events=rows,
    )


def run(fixture, monkeypatch, capsys, code=0):
    source, export = fixture
    path = source.parent / "parsed.json"
    export["events"].reverse()
    path.write_text(json.dumps(export))
    monkeypatch.setattr(
        sys, "argv", ["parser_check", str(source), "--session-review", "--export", str(path)]
    )
    capsys.readouterr()
    assert parser_check.main() == code
    result = capsys.readouterr()
    assert not result.err
    assert all(k not in result.out for k in ["private-group", "10.20.", "CEF:", str(source)])
    return json.loads(result.out)


def test_relabeling_and_reordered_rows_preserve_membership(fixture, monkeypatch, capsys):
    report = run(fixture, monkeypatch, capsys)
    assert report["session_review"]["continuity"] == "pass"
    assert report["session_review"]["separation"] == "pass"


def test_equal_totals_can_hide_both_faults(fixture, monkeypatch, capsys):
    rows = fixture[1]["events"]
    rows[2]["fields"]["session_id"] = rows[1]["fields"]["session_id"]
    rows[4]["fields"]["session_id"] = rows[1]["fields"]["session_id"]
    result = run(fixture, monkeypatch, capsys, 1)["session_review"]
    assert result["planned_sessions"] == result["observed_groups"] == 2
    assert result["split_sessions"] == result["merged_groups"] == 1
    assert result["first_split_lines"] == [1, 3]
    assert result["first_merge_lines"] == [2, 3]


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "blank",
        "mixed",
        "dropped",
        "duplicate",
        "tuple",
        "time",
        "digest",
        "partial",
        "unknown",
        "boolean",
    ],
)
def test_incomplete_evidence_never_establishes_session_continuity(
    fixture, monkeypatch, capsys, fault
):
    data = fixture[1]
    rows = data["events"]
    first = rows[0]["fields"]
    if fault == "missing":
        first.pop("session_id")
    elif fault == "blank":
        first["session_id"] = "  "
    elif fault == "mixed":
        first["session_id"] = 1
    elif fault == "dropped":
        rows.pop()
    elif fault == "duplicate":
        rows.append(rows[0])
    elif fault == "tuple":
        first["spt"] += 1
    elif fault == "time":
        first["eventtime"] += 1
    elif fault == "digest":
        data["telemetry_sha256"] = "a" * 64
    elif fault == "partial":
        data["complete"] = False
    elif fault == "unknown":
        first["other"] = 4
    else:
        first["session_id"] = True
    code = 2 if fault in ("digest", "partial", "unknown", "boolean") else 1
    result = run(fixture, monkeypatch, capsys, code)
    if fault in ("missing", "blank", "mixed"):
        assert result["session_review"]["continuity"] == "unassessed"
        assert "split_sessions" not in result["session_review"]
    else:
        assert "session_review" not in result


def test_unrelated_or_incompatible_requests_are_rejected(tmp_path, fixture):
    source, _ = fixture
    with pytest.raises(parser_check.Inconclusive):
        parser_check.check(source, None, sessions=True, baseline=tmp_path / "before")
    with pytest.raises(parser_check.Inconclusive):
        parser_check.check(pack(tmp_path, technique="REP-011"), None, sessions=True)


def compare(fixture, monkeypatch, capsys, update, code):
    from copy import deepcopy

    source, candidate = fixture
    baseline = dict(deepcopy(candidate), parser_revision="v1")
    update(baseline, candidate)
    baseline["events"].reverse()
    before, after = (source.parent / name for name in ("before", "after"))
    before.write_text(json.dumps(baseline))
    after.write_text(json.dumps(candidate))
    monkeypatch.setattr(
        sys,
        "argv",
        ["parser_check", str(source), "--session-review", "--compare", str(before), str(after)],
    )
    capsys.readouterr()
    assert parser_check.main() == code
    output = capsys.readouterr()
    assert not output.err
    assert all(x not in output.out for x in ("private-group", "CEF:", "10.20.", str(source)))
    return json.loads(output.out)


@pytest.mark.parametrize("case", ["renamed", "recovered", "persistent", "moved"])
def test_compare_session_faults_by_pair(fixture, monkeypatch, capsys, case):
    def change(old, new):
        if case != "renamed":
            old["events"][2]["fields"]["session_id"] = old["events"][1]["fields"]["session_id"]
        if case in {"persistent", "moved"}:
            index = 2 if case == "persistent" else 4
            new["events"][index]["fields"]["session_id"] = new["events"][1]["fields"]["session_id"]
        for row in new["events"]:
            row["fields"]["session_id"] = int(
                row["fields"]["session_id"].removeprefix("private-group-")
            )

    failed = case in {"persistent", "moved"}
    data = compare(fixture, monkeypatch, capsys, change, int(failed))
    assert data["delivery"] == data["detection"] == "not_run"
    assert data["verdict"] == ("fail" if failed else "pass")
    assert data["regression"] == (case == "moved")
    assert not any(data["changes"].values())
    assert data["candidate"]["session_review"]["observed_groups"] == 2
    pairs = data["session_changes"]
    if case == "moved":
        assert pairs["split"]["newly_broken"]["first_lines"] == [1, 5]
        assert pairs["split"]["persistent"] == dict(pairs=1, first_lines=[3, 5])
        assert pairs["merge"]["recovered"]["first_lines"] == [2, 3]
        assert pairs["merge"]["newly_broken"]["first_lines"] == [2, 5]
    for kind in pairs.values():
        assert (kind["newly_broken"]["pairs"] > 0) == (case == "moved")
        assert (kind["recovered"]["pairs"] > 0) == (case in {"moved", "recovered"})
        if case == "persistent":
            assert kind["persistent"]["pairs"] > 0
        if case == "renamed":
            assert all(v == dict(pairs=0, first_lines=None) for v in kind.values())


@pytest.mark.parametrize("side", ["baseline", "candidate"])
@pytest.mark.parametrize(
    "fault", ["missing_id", "mixed", "duplicate", "tuple", "digest", "revision", "parser"]
)
def test_unusable_comparison_cannot_claim_session_recovery(
    fixture, monkeypatch, capsys, side, fault
):
    def change(old, new):
        export = old if side == "baseline" else new
        rows = export["events"]
        fields = rows[0]["fields"]
        if fault == "missing_id":
            fields.pop("session_id")
        elif fault == "mixed":
            fields["session_id"] = 9
        elif fault == "duplicate":
            rows.append(rows[0])
        elif fault == "tuple":
            fields["spt"] += 1
        elif fault == "digest":
            export["telemetry_sha256"] = "0" * 64
        elif fault == "revision":
            new["parser_revision"] = old["parser_revision"]
        else:
            export["parser"] = "another"

    invalid = fault in {"digest", "revision", "parser"}
    data = compare(fixture, monkeypatch, capsys, change, 2 if invalid or side == "baseline" else 1)
    assert data.get("session_changes") is None
    if not invalid:
        assert data["regression"] is (
            True if side == "candidate" and fault in {"tuple", "duplicate"} else None
        )


def test_session_change_counts_match_exhaustive_pairs():
    from random import Random
    from types import SimpleNamespace

    from tools import session_review

    rng = Random(1337)
    for _ in range(80):
        labels = [tuple(rng.randrange(3) for _ in range(3)) for _ in range(19)]
        events = [SimpleNamespace(session_id=p) for p, _, _ in labels]

        def rows(index, labels=labels):
            return [
                parser_check.Row(line=i, fields={"session_id": item[index]})
                for i, item in enumerate(labels, 1)
            ]

        actual = session_review.compare(events, rows(1), rows(2))
        expected = {
            kind: {key: [] for key in ("newly_broken", "recovered", "persistent")}
            for kind in ("split", "merge")
        }
        for j, right in enumerate(labels):
            for i, left in enumerate(labels[:j]):
                same, old, new = (x == y for x, y in zip(left, right, strict=True))
                if same == old == new:
                    continue
                change = (
                    "persistent" if old == new else "recovered" if new == same else "newly_broken"
                )
                expected["split" if same else "merge"][change].append([i + 1, j + 1])
        for kind, groups in expected.items():
            for key, pairs in groups.items():
                assert actual[kind][key] == dict(
                    pairs=len(pairs), first_lines=pairs[0] if pairs else None
                )
