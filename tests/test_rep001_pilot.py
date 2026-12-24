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
from replicant.transport.syslog import SendStats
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
            marker_attestation="applied: ReplicantSynthetic (forced by --mark-synthetic)",
            started_at=stamp(anchor),
            ended_at=stamp(anchor + 900),
            transport="udp",
            target="fixture.test:514/udp",
            rate=2000,
            updated_at=stamp(anchor + 900),
            syslog_format="rfc3164",
            syslog_timezone="utc",
            send_stats=SendStats(sends=count, bytes=count * 500).as_dict(),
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


def independent_scope(pair: Path) -> Path:
    """Model a separately supplied approval that matches the synthetic lab."""
    path = pair / "current.json"
    path.write_bytes((pair / "scope.json").read_bytes())
    return path


@pytest.mark.parametrize(
    ("transport", "target"),
    [("file", "private-value"), ("none", "dry-run"), ("udp", "dry-run"), ("tcp", " ")],
)
def test_offline_manifests_cannot_support_a_pilot(pair, transport, target):
    for side in ("positive", "negative"):
        path = pair / f"{side}.manifest.json"
        data = json.loads(path.read_text())
        data.update(transport=transport, target=target)
        path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    assert all(result[side]["stage"] == "manifest" for side in ("positive", "negative"))
    assert "private-value" not in json.dumps(result)


@pytest.mark.parametrize(
    ("start_offset", "through_offset", "expected"),
    [
        (-5, -6, "pass"),
        (-5, -5, "inconclusive"),
        (-5, -1, "inconclusive"),
        (5, -1, "pass"),
        (5, 0, "inconclusive"),
    ],
)
def test_positive_observation_must_finish_before_both_negative_clocks(
    pair, start_offset, through_offset, expected
):
    start = NOW - 2000
    manifest = pair / "negative.manifest.json"
    data = json.loads(manifest.read_bytes())
    data["started_at"] = datetime.fromtimestamp(start + start_offset, UTC).isoformat()
    manifest.write_text(json.dumps(data))
    path = pair / "positive.json"
    export = json.loads(path.read_bytes())
    export["observed_through"] = start + through_offset
    path.write_text(json.dumps(export))
    result = review(pair, NOW)
    assert result["verdict"] == expected
    if expected == "inconclusive":
        assert result["stage"] == "pair" and result["issues"] == ["overlapping_runs"]


@pytest.mark.parametrize(
    ("field", "value", "both"),
    [
        ("syslog_format", "rfc5424", False),
        ("syslog_timezone", "local", False),
        ("syslog_format", None, True),
        ("syslog_timezone", None, True),
        ("syslog_format", "private-value", True),
        ("syslog_timezone", "private-value", True),
    ],
)
def test_mixed_or_unknown_syslog_settings_invalidate_the_pair(pair, field, value, both):
    for side in (("positive", "negative") if both else ("negative",)):
        path = pair / f"{side}.manifest.json"
        data = json.loads(path.read_bytes())
        data[field] = value
        path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive" and result["stage"] == "pair"
    assert result["issues"] == [field] and "private-value" not in json.dumps(result)


def test_pair_issues_identify_all_conflicts_without_private_values(pair):
    path = pair / "negative.manifest.json"
    data = json.loads(path.read_bytes())
    data.update(
        target="private-value",
        replicant_version="private-value",
        syslog_format="rfc5424",
        syslog_timezone="local",
    )
    path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["issues"] == [
        "collector_mismatch",
        "version_mismatch",
        "syslog_format",
        "syslog_timezone",
    ]
    assert "private-value" not in json.dumps(result)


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


def negative_report(pair, change):
    path = pair / "negative.json"
    export = json.loads(path.read_bytes())
    change(export)
    path.write_text(json.dumps(export))
    original = path.read_bytes()
    report = review(pair, NOW)
    assert path.read_bytes() == original
    assert report["positive"]["verdict"] == "pass"
    row = report["negative"]
    assert row["matched"] is None
    return row


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("run_id", "unexpected-private-run"),
        ("src", "unexpected-private-source"),
        ("dst", "unexpected-private-address"),
        ("proto", 255),
        ("dpt", 32543),
        ("eventtime", NOW * 1000),
        ("out_bytes", 123456789),
    ],
)
def test_diagnose_individual_mapping_drift_without_values(pair, field, changed):
    row = negative_report(pair, lambda data: data["events"][0].update({field: changed}))
    assert row["stage"] == "mapping" and row["verdict"] == "fail"
    assert row["missing"] == row["unexpected"] == 1
    assert row["exact_rows"] == 15 and row["duplicate_excess"] == 0
    assert row["field_differences"] == {field: dict(missing=1, unexpected=1)}
    assert str(changed) not in json.dumps(row)


@pytest.mark.parametrize(
    ("operation", "missing", "extra", "duplicates"),
    [
        ("extra_copy", 0, 1, 1),
        ("drop", 1, 0, 0),
        ("drop_duplicate", 1, 1, 1),
        ("swap", 2, 2, 0),
    ],
)
def test_row_reconciliation_preserves_multiplicity_and_associations(
    pair, operation, missing, extra, duplicates
):
    def change(data):
        rows = data["events"]
        if operation in ("drop", "drop_duplicate"):
            rows.pop()
        if operation in ("extra_copy", "drop_duplicate"):
            rows.append(rows[0])
        if operation == "swap":
            a = rows[0]
            b = next(row for row in rows if row["out_bytes"] != a["out_bytes"])
            a["eventtime"], b["eventtime"] = b["eventtime"], a["eventtime"]

    row = negative_report(pair, change)
    assert row["stage"] == "mapping" and row["verdict"] == "fail"
    assert row["missing"] == missing and row["unexpected"] == extra
    assert row["duplicate_excess"] == duplicates
    assert row["exact_rows"] + missing == row["planned"]
    assert row["exact_rows"] + extra == row["parsed"]
    if operation == "swap":
        assert row["field_differences"] == {}
    else:
        assert row["field_differences"]["eventtime"] == dict(missing=missing, unexpected=extra)


@pytest.mark.parametrize("delta", [-1, 2])
def test_receipt_gap_precedes_field_diagnosis(pair, delta):
    row = negative_report(pair, lambda data: data.update(raw_count=16 + delta, events=[]))
    assert row["stage"] == "receipt" and row["verdict"] == "fail"
    assert row["receipt_delta"] == delta and "field_differences" not in row


def test_incomplete_window_lists_every_gap_before_attempting_mapping(pair):
    def change(data):
        data.update(complete=False, events=[], query_start=NOW, observed_through=NOW - 1000)

    row = negative_report(pair, change)
    assert row["verdict"] == "inconclusive" and row["stage"] == "observation"
    assert row["issues"] == ["incomplete_export", "late_query_start", "short_window"]
    assert row["shortfall_seconds"] == 20
    assert "field_differences" not in row


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        (dict(observed_through=NOW + 1), "future_observation"),
        (dict(run_id="private-wrong-id"), "run_mismatch"),
        (dict(revision={**REV, "parser_revision": "private-old-parser"}), "revision_mismatch"),
    ],
)
def test_observation_identifies_invalid_scope_and_timing(pair, change, issue):
    row = negative_report(pair, lambda data: data.update(change))
    assert row["verdict"] == "inconclusive"
    assert row["issues"] == [issue]
    assert "private-" not in json.dumps(row)


def test_validation_diagnostics_identify_file_without_private_keys(pair):
    path = pair / "positive.json"
    data = json.loads(path.read_bytes())
    data["events"][0]["sensitive-column-name"] = "private-input"
    path.write_text(json.dumps(data))
    report = review(pair, NOW)
    assert report["verdict"] == "inconclusive" and report["stage"] == "inputs"
    assert "sensitive-column-name" not in json.dumps(report)
    assert "private-input" not in json.dumps(report)
    assert report["file"] == "positive.json"
    assert report["field"][:2] == ["events", 0]


@pytest.mark.parametrize(
    ("file", "key"),
    [
        ("scope", "parser_revision"),
        ("positive.manifest", "sends"),
        ("negative.manifest", "controls"),
        ("positive", "rule_revision"),
        ("negative", "complete"),
        ("negative", "out_bytes"),
    ],
)
def test_duplicate_input_key_is_inconclusive_and_private(pair, file, key):
    path = pair / f"{file}.json"
    token = f'"{key}":'
    earlier = "0" if key == "sends" else '"private-value"'
    path.write_text(path.read_text().replace(token, f"{token}{earlier}, {token}", 1))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    assert result["stage"] == "inputs" and result["file"] == path.name
    assert "private-value" not in json.dumps(result)


def test_later_empty_array_cannot_hide_a_benign_alert(pair):
    path = pair / "negative.json"
    original = path.read_text()
    data = json.loads(original)
    alert = json.loads((pair / "positive.json").read_text())["alerts"][0]
    row = data["events"][0]
    alert.update(
        run_id=data["run_id"],
        src=row["src"],
        dst=row["dst"],
        dpt=row["dpt"],
        alert_id="private-benign",
        fired_at=row["eventtime"] + 1,
    )
    data["alerts"] = [alert]
    path.write_text(json.dumps(data))
    assert review(pair, NOW)["verdict"] == "fail"
    raw = json.dumps(data)[:-1] + r', "al\u0065rts": []}'
    path.write_text(raw)
    report = review(pair, NOW)
    assert report["verdict"] == "inconclusive"
    assert report["file"] == "negative.json" and "private-benign" not in json.dumps(report)
    assert path.read_text() == raw


@pytest.mark.parametrize(
    "key",
    [
        "status",
        "error",
        "partial",
        "speed",
        "updated_at",
        "rate",
        "send_stats.bytes",
        "send_stats.reconnects",
        "send_stats.resent",
    ],
)
def test_missing_final_fields_do_not_inherit_loader_defaults(pair, key):
    path = pair / "negative.manifest.json"
    data = json.loads(path.read_bytes())
    section, sep, name = key.partition(".")
    if sep:
        del data[section][name]
    else:
        del data[key]
    path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    row = result["negative"]
    assert row["stage"] == "manifest" and row["matched"] is None


@pytest.mark.parametrize(
    ("field", "value", "issue"),
    [
        ("bytes", -1, "send_stats"),
        ("bytes", 15, "send_stats"),
        ("reconnects", 1, "send_stats"),
        ("resent", 1, "send_stats"),
        ("resent", -1, "send_stats"),
        ("rate", 0, "final_state"),
        ("error", "", "final_state"),
        ("updated_at", "private-value", "final_state"),
        ("marker_attestation", "applied: ReplicantSyntheticFake", "marker_attestation"),
        (
            "marker_attestation",
            "applied: ReplicantSynthetic (default for non-loopback send to private-value)",
            "marker_attestation",
        ),
    ],
)
def test_contradictory_final_fields_stop_before_counting_alerts(pair, field, value, issue):
    path = pair / "positive.manifest.json"
    data = json.loads(path.read_bytes())
    (data if field in data else data["send_stats"])[field] = value
    path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == "inconclusive"
    row = result["positive"]
    assert row["stage"] == "manifest" and row["matched"] is None
    assert row["issues"] == [issue] and "private-value" not in json.dumps(result)


@pytest.mark.parametrize(
    ("target", "transport", "verdict"),
    [
        ("2001:db8::1:514/udp", "udp", "pass"),
        ("2001:db8::1:514/tcp", "tcp", "pass"),
        ("2001:db8::1:6514/tls", "tls", "pass"),
        ("2001:db8::1:6514/tcp", "tls", "inconclusive"),
        ("2001:db8::1:0/udp", "udp", "inconclusive"),
        ("2001:db8::1:99999/udp", "udp", "inconclusive"),
        ("2001:db8::1:abc/udp", "udp", "inconclusive"),
    ],
)
def test_final_target_matches_transport_and_default_marker(pair, target, transport, verdict):
    for side in ("positive", "negative"):
        path = pair / f"{side}.manifest.json"
        data = json.loads(path.read_bytes())
        data.update(
            target=target,
            transport=transport,
            marker_attestation=(
                "applied: ReplicantSynthetic " "(default for non-loopback send to 2001:db8::1)"
            ),
        )
        path.write_text(json.dumps(data))
    result = review(pair, NOW)
    assert result["verdict"] == verdict
    assert "2001:db8" not in json.dumps(result)
