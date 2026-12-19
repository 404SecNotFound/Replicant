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
"""Synthetic decision records exercise the scorer. No measured reviewer times here."""

import json
import shutil
import sys

import pytest

from tests.test_rep001_pilot import NOW, make_pair
from tools.rep001_review import evaluate, main


def edit(path, **fields):
    data = json.loads(path.read_bytes())
    path.write_text(json.dumps({**data, **fields}))


@pytest.fixture
def packet(tmp_path):
    pair = make_pair(tmp_path)
    root = pair / "packet"
    for side in ("a", "b"):
        (root / side).mkdir(parents=True)
        for name in ["scope", "positive", "negative", "positive.manifest", "negative.manifest"]:
            shutil.copyfile(pair / f"{name}.json", root / side / f"{name}.json")
    for name in ["scope", "positive", "negative"]:
        path = root / "b" / f"{name}.json"
        data = json.loads(path.read_bytes())
        edit(
            path,
            revision={**data["revision"], "rule_revision": "4"},
            **({"alerts": []} if name == "positive" else {}),
        )
    gap = json.loads((pair / "positive.json").read_bytes())
    gap.update(complete=False, events=gap["events"][:-1], alerts=[])
    (root / "gap.json").write_text(json.dumps(gap))
    (root / "design.json").write_text(
        json.dumps(dict(reference_revision="3", weakened_revision="4"))
    )
    return root


def run(root, *args):
    return evaluate(root, NOW, *args)


def fill(root):
    for method, seconds in [("normal", 80), ("assisted", 50)]:
        form = run(root, method)
        assert form["method"] == method
        assert form["a"]["decision"] is None and form["b"]["positive"] is None
        form.update(
            gap="inconclusive",
            a=dict(
                positive="match",
                negative="quiet",
                decision="approve",
                started_at=NOW - 300,
                decided_at=NOW - 300 + seconds,
                flagged_at=None,
            ),
            b=dict(
                positive="quiet",
                negative="quiet",
                decision="withhold",
                started_at=NOW - 100,
                decided_at=NOW - 100 + seconds,
                flagged_at=NOW - 80,
            ),
        )
        (root / f"{method}.json").write_text(json.dumps(form))


def test_identical_evidence_and_separate_decision_times(packet):
    fill(packet)
    report = run(packet)
    assert report["verdict"] == "scored"
    assert report["regressed_revision"] == "b"
    assert report["normal"]["caught_regression"] is True
    assert report["assisted"]["all_correct"] is True
    assert report["normal"]["a"]["sign_off_seconds"] == 80
    assert report["normal"]["a"]["withheld_seconds"] is None
    assert report["assisted"]["b"]["sign_off_seconds"] is None
    assert report["assisted"]["b"]["withheld_seconds"] == 50
    assert report["normal_minus_assisted_seconds"] == {"a": 30, "b": 30}


def test_false_alert_regression_and_reversed_assignment(packet):
    old = json.loads((packet / "a/positive.json").read_bytes())
    alert = dict(old["alerts"][0], rule_revision="4", alert_id="new-positive")
    edit(packet / "b/positive.json", alerts=[alert])
    negative = json.loads((packet / "b/negative.json").read_bytes())
    row = negative["events"][0]
    false_alert = dict(alert, **{k: row[k] for k in ("src", "dst", "dpt", "run_id")})
    false_alert.update(fired_at=row["eventtime"], alert_id="false")
    edit(packet / "b/negative.json", alerts=[false_alert])
    (packet / "b").rename(packet / "swap")
    (packet / "a").rename(packet / "b")
    (packet / "swap").rename(packet / "a")
    fill(packet)
    for method in ("normal", "assisted"):
        path = packet / f"{method}.json"
        data = json.loads(path.read_bytes())
        edit(path, a=dict(data["b"], positive="match", negative="match"), b=data["a"])
    report = run(packet)
    assert report["regressed_revision"] == "a"
    assert report["normal"]["caught_regression"] is True
    assert report["assisted"]["all_correct"] is True


@pytest.mark.parametrize(
    ("fields", "caught"),
    [
        ({"gap": "quiet"}, True),
        ({"a": {"decision": "withhold"}}, True),
        ({"b": {"positive": "inconclusive"}}, False),
        ({"b": {"flagged_at": None}}, False),
        ({"b": {"decision": "approve"}}, False),
    ],
)
def test_no_speed_credit_for_incorrect_decisions(packet, fields, caught):
    fill(packet)
    path = packet / "assisted.json"
    data = json.loads(path.read_bytes())
    for k, v in fields.items():
        if isinstance(v, dict):
            data[k].update(v)
        else:
            data[k] = v
    path.write_text(json.dumps(data))
    report = run(packet)
    assert report["assisted"]["caught_regression"] is caught
    assert not report["assisted"]["all_correct"]
    assert report["normal_minus_assisted_seconds"] is None


@pytest.mark.parametrize(
    "change",
    [
        {"started_at": NOW - 5000},
        {"decided_at": NOW + 1},
        {"started_at": NOW - 40},
        {"flagged_at": NOW - 101},
        {"flagged_at": NOW - 10},
        {"flagged_at": True},
    ],
)
def test_invalid_chronology_is_inconclusive(packet, change):
    fill(packet)
    path = packet / "assisted.json"
    edit(path, b={**json.loads(path.read_bytes())["b"], **change})
    assert run(packet)["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("file", "fields"),
    [
        ("a/positive", {"complete": False}),
        ("b/positive", {"raw_count": 15}),
        ("b/negative", {"events": []}),
        ("b/negative", {"query_start": NOW - 2100}),
        ("b/negative.manifest", {"target": "changed"}),
        ("gap", {"complete": True}),
        ("gap", {"run_id": "unrelated"}),
        ("b/scope", {"settle_seconds": 119}),
        ("b/positive", {"observed_through": NOW - 2900}),
    ],
)
def test_drift_or_incomplete_pair_blocks_even_blank_forms(packet, file, fields):
    edit(packet / f"{file}.json", **fields)
    assert run(packet, "normal")["verdict"] == "inconclusive"


def test_incomplete_flag_needs_a_real_data_gap(packet):
    edit(
        packet / "gap.json", events=json.loads((packet / "a/positive.json").read_bytes())["events"]
    )
    assert run(packet, "normal")["verdict"] == "inconclusive"


def test_same_rule_revision_or_parser_change_is_incomparable(packet):
    for change in [{"rule_revision": "3"}, {"parser_revision": "other"}]:
        for name in ("scope", "positive", "negative"):
            path = packet / "b" / f"{name}.json"
            revision = json.loads(path.read_bytes())["revision"]
            edit(path, revision={**revision, "rule_revision": "4", **change})
        assert run(packet, "normal")["verdict"] == "inconclusive"


def test_neither_revision_has_a_measured_regression(packet):
    alert = json.loads((packet / "a/positive.json").read_bytes())["alerts"][0]
    edit(packet / "b/positive.json", alerts=[dict(alert, rule_revision="4", alert_id="new")])
    assert run(packet, "normal")["verdict"] == "inconclusive"


@pytest.mark.parametrize("change", [{"method": "normal"}, {"packet_sha256": "0" * 64}])
def test_review_bound_to_method_and_packet(packet, change):
    fill(packet)
    edit(packet / "assisted.json", **change)
    assert run(packet)["verdict"] == "inconclusive"


def test_overlapping_collections_withhold_both_worksheets(packet):
    from datetime import UTC, datetime

    for side in ("a", "b"):
        edit(
            packet / side / "negative.manifest.json",
            started_at=datetime.fromtimestamp(NOW - 2005, UTC).isoformat(),
        )
        edit(packet / side / "positive.json", observed_through=NOW - 2004)
    edit(packet / "gap.json", observed_through=NOW - 2004)
    for method in ("normal", "assisted"):
        data = evaluate(packet, NOW, method)
        assert data.get("verdict") == "inconclusive" and data["stage"] == "packet"
        assert "packet_sha256" not in data


def test_replaced_files_cannot_reuse_a_review(packet):
    fill(packet)
    with (packet / "gap.json").open("a") as out:
        out.write("\n")
    assert run(packet)["verdict"] == "inconclusive"


def test_cli_keeps_invalid_records_private(packet, monkeypatch, capsys):
    fill(packet)
    monkeypatch.setattr(sys, "argv", ["review", str(packet)])
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "scored"
    edit(packet / "normal.json", gap="private-data")
    assert main() == 2
    result = capsys.readouterr()
    assert not result.err and "private-data" not in result.out
    assert json.loads(result.out)["verdict"] == "inconclusive"


def test_predeclared_reference_must_really_pass(packet):
    edit(packet / "design.json", reference_revision="4", weakened_revision="3")
    assert run(packet, "assisted")["verdict"] == "inconclusive"


def test_reusing_an_alert_under_another_revision_is_not_evidence(packet):
    negative = json.loads((packet / "b/negative.json").read_bytes())
    row = negative["events"][0]
    alert = {k: row[k] for k in ("src", "dst", "dpt", "run_id")}
    alert.update(
        rule_id="fixture rule", rule_revision="4", fired_at=row["eventtime"], alert_id="positive"
    )
    edit(packet / "b/negative.json", alerts=[alert])
    assert run(packet, "assisted")["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("file", "key"),
    [
        ("design", "weakened_revision"),
        ("gap", "complete"),
        ("normal", "decision"),
        ("assisted", "gap"),
    ],
)
def test_duplicate_worksheet_keys_cannot_set_decision_or_credit(packet, file, key):
    fill(packet)
    path = packet / f"{file}.json"
    token = f'"{key}":'
    path.write_text(path.read_text().replace(token, f'{token}"private-value", {token}', 1))
    report = run(packet, "normal") if file in ("gap", "design") else run(packet)
    assert report.get("verdict") == "inconclusive"
    assert "private-value" not in json.dumps(report)
    assert "normal_minus_assisted_seconds" not in report
