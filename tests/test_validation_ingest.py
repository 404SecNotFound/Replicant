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
"""Real loopback ingestion and deliberate failure-path coverage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.replay import replay_evidence
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import FileLogSource, FixtureSource, parse_cef_line
from replicant.validation.verdict import Verdict

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def _request() -> RunRequest:
    return RunRequest(
        technique_id="REP-011",
        intensity="low",
        seed=7,
        no_send=True,
        pace="burst",
    )


@pytest.mark.parametrize("transport", ("udp", "tcp"))
def test_real_transport_is_observed_and_packaged(tmp_path: Path, transport: str) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    result = Orchestrator(CATALOG, settings).validate(
        _request(),
        tier="ingest",
        ingest_transport=transport,
        evidence_root=tmp_path / "evidence",
    )
    assert result.verdict == Verdict.PASS
    assert result.observed_events == result.expected_events == 2
    assert result.dimensions["delivery"] == "pass"
    assert result.dimensions["detection"] == "not_run"
    assert result.evidence_path is not None
    evidence = Path(result.evidence_path)
    assert {path.name for path in evidence.iterdir()} == {
        "REPORT.md",
        "contract.yaml",
        "manifest.json",
        "mapping.md",
        "replay.json",
        "result.json",
        "telemetry.cef",
        "telemetry.json",
    }
    assert "does not prove that any SIEM rule fired" in (evidence / "REPORT.md").read_text()
    replay = replay_evidence(evidence, CATALOG, settings)
    assert replay.matches
    assert replay.parameters_match
    recipe = json.loads((evidence / "replay.json").read_text(encoding="utf-8"))
    manifest = json.loads((evidence / "manifest.json").read_text(encoding="utf-8"))
    assert recipe["effective_params"] == manifest["params"]


def test_dropped_receiver_record_is_fail_no_events_not_a_crash(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    result = Orchestrator(CATALOG, settings).validate(
        _request(),
        tier="ingest",
        evidence_root=tmp_path / "evidence",
        _drop_last_observed=True,
    )
    assert result.verdict == Verdict.FAIL_NO_EVENTS
    assert result.observed_events == result.expected_events - 1
    assert any(check.id == "ingest-count" and check.status == "fail" for check in result.checks)


def test_ingest_forces_its_local_correlation_marker(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"), no_marker=True)
    result = Orchestrator(CATALOG, settings).validate(
        _request(), tier="ingest", evidence_root=tmp_path / "evidence"
    )
    assert result.verdict == Verdict.PASS
    assert result.observed_events == result.expected_events


def test_plan_pack_opening_states_that_no_collector_was_configured(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    result = Orchestrator(CATALOG, settings).validate(
        _request(), tier="plan", evidence_root=tmp_path / "evidence"
    )
    report = (Path(result.evidence_path or "") / "REPORT.md").read_text(encoding="utf-8")
    assert report.splitlines()[2].startswith("No collector was configured")


def test_fixture_and_file_sources_filter_by_run_and_window(tmp_path: Path) -> None:
    fixture = FixtureSource(
        [
            {"run_id": "RUN-A", "eventtime": 10, "src": "10.0.0.1"},
            {"run_id": "RUN-B", "eventtime": 10, "src": "10.0.0.2"},
        ]
    )
    assert len(fixture.fetch("RUN-A", (0, 20)).records) == 1

    line = (
        "<189>Sep  8 12:00:00 FGT CEF:0|Fortinet|Fortigate|v7|00013|name|3|"
        "FTNTFGTeventtime=10 flexString1Label=ReplicantSynthetic flexString1=RUN-A "
        "msg=a value\\=with equals"
    )
    parsed = parse_cef_line(line)
    assert parsed["msg"] == "a value=with equals"
    path = tmp_path / "capture.log"
    path.write_text(line + "\n", encoding="utf-8")
    observed = FileLogSource(path).fetch("RUN-A", (0, 20))
    assert len(observed.records) == 1
    assert observed.records[0]["flexString1"] == "RUN-A"


def test_result_json_matches_returned_result(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    result = Orchestrator(CATALOG, settings).validate(
        _request(), tier="plan", evidence_root=tmp_path / "evidence"
    )
    stored = json.loads((Path(result.evidence_path or "") / "result.json").read_text())
    assert stored == result.model_dump(mode="json")


def test_replay_rejects_effective_parameter_mismatch(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    result = Orchestrator(CATALOG, settings).validate(
        _request(), tier="plan", evidence_root=tmp_path / "evidence"
    )
    evidence = Path(result.evidence_path or "")
    replay_path = evidence / "replay.json"
    recipe = json.loads(replay_path.read_text(encoding="utf-8"))
    recipe["effective_params"]["countries"] += 1
    replay_path.write_text(json.dumps(recipe), encoding="utf-8")

    replay = replay_evidence(evidence, CATALOG, settings)
    assert replay.matches is False
    assert replay.parameters_match is False


def test_large_evidence_pack_uses_explicit_bounded_sample(tmp_path: Path) -> None:
    settings = Settings(manifest_dir=str(tmp_path / "manifests"))
    request = RunRequest(
        technique_id="REP-004",
        intensity="low",
        seed=7,
        no_send=True,
        pace="burst",
    )
    result = Orchestrator(CATALOG, settings).validate(
        request, tier="plan", evidence_root=tmp_path / "evidence"
    )
    evidence = Path(result.evidence_path or "")
    telemetry = json.loads((evidence / "telemetry.json").read_text(encoding="utf-8"))
    assert telemetry["original_count"] == result.observed_events
    assert telemetry["sample_count"] == 10_000
    assert telemetry["truncated"] is True
    assert telemetry["sample_strategy"] == "first-middle-last"
    assert len((evidence / "telemetry.cef").read_text(encoding="utf-8").splitlines()) == 10_000
    report = (evidence / "REPORT.md").read_text(encoding="utf-8")
    assert "bounded first/middle/last sample" in report


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
@pytest.mark.parametrize("transport", ["udp", "tcp"])
@pytest.mark.parametrize("change", ["duplicate", "reverse", "partial", "value", "drop-first"])
def test_capture_identity_and_evidence(tmp_path, monkeypatch, vendor, transport, change):
    import re

    from replicant.validation.receiver import LocalSyslogReceiver

    close = LocalSyslogReceiver.close

    def alter_capture(receiver):
        close(receiver)
        lines = receiver.path.read_text().splitlines()
        assert len(lines) == 2 and lines[0] != lines[1]
        if change == "duplicate":
            lines[1] = lines[0]
        elif change == "reverse":
            lines.reverse()
        elif change == "partial":
            lines[0] = re.sub(r" src=[^ ]+", "", lines[0])
        elif change == "value":
            lines[0] = re.sub(r" src=[^ ]+", " src=192.0.2.255", lines[0])
        else:
            lines.pop(0)
        receiver.path.write_text("\n".join(lines) + "\n")

    monkeypatch.setattr(LocalSyslogReceiver, "close", alter_capture)
    settings = Settings(manifest_dir=str(tmp_path), vendor=vendor)
    result = Orchestrator(CATALOG, settings).validate(
        _request(), tier="ingest", ingest_transport=transport
    )
    path = Path(result.evidence_path)
    sample = json.loads((path / "telemetry.json").read_text())
    assert sample["events"] == [
        parse_cef_line(line) for line in (path / "telemetry.cef").read_text().splitlines()
    ]
    assert sample["source"] == "received_cef"
    payloads = next(check for check in result.checks if check.id == "ingest-payloads")
    if change == "reverse":
        assert result.verdict == Verdict.PASS
        assert "reordered=1" in payloads.observed
        assert [link["plan_index"] for link in sample["links"]] == [1, 0]
    else:
        assert result.verdict == Verdict.FAIL_NO_EVENTS
        assert "missing=1" in payloads.observed
        assert "proves delivery" not in (path / "REPORT.md").read_text()
        if change == "duplicate":
            assert sample["links"][1]["match"] == "duplicate"
            assert "duplicates=1" in payloads.observed
        elif change == "drop-first":
            assert sample["links"][0]["plan_index"] == 1
        else:
            assert sample["links"][0]["match"] == "unexpected"
            assert sample["links"][0]["control"] is None


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
def test_mixed_families_validate_only_their_own_fields(tmp_path, vendor):
    settings = Settings(manifest_dir=str(tmp_path), vendor=vendor)
    result = Orchestrator(CATALOG, settings).validate(
        _request().model_copy(update={"technique_id": "REP-018"}),
        tier="ingest",
        ingest_transport="tcp",
    )
    assert result.verdict == Verdict.PASS, result.checks


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
def test_native_window_boundaries_and_invalid_times(tmp_path, vendor):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, benign_marker=True))
    event = orch.build_plan(_request()).events[0]
    lines = [
        orch.render_line(event.model_copy(update={"eventtime": t}), run_id="RUN-A")
        for t in (9, 10, 20, 21)
    ]
    path = tmp_path / "capture.log"
    path.write_text("\n".join(lines))
    sources = [FileLogSource(path), FixtureSource([parse_cef_line(line) for line in lines])]
    for source in sources:
        assert len(source.fetch("RUN-A", (10, 20)).records) == 2
    key = "FTNTFGTeventtime" if vendor == "fortigate" else "rt"
    bad = parse_cef_line(lines[0])
    bad[key] = "bad"
    missing = {k: v for k, v in bad.items() if k != key}
    observation = FixtureSource([bad, missing]).fetch("RUN-A", (10, 20))
    assert not observation.records and len(observation.undetermined) == 2


def test_replay_separates_artifact_changes_from_plan_identity(tmp_path):
    settings = Settings(manifest_dir=str(tmp_path))
    result = Orchestrator(CATALOG, settings).validate(_request())
    path = Path(result.evidence_path)
    assert replay_evidence(path, CATALOG, settings).artifacts_match is True
    (path / "telemetry.cef").write_text("edited")
    replay = replay_evidence(path, CATALOG, settings)
    assert replay.matches and replay.artifacts_match is False
    assert replay.changed_artifacts == ["telemetry.cef"]


def test_failed_archive_never_publishes_half_a_pack(tmp_path, monkeypatch):
    import zipfile

    def fail(*args, **kwargs):
        raise OSError("archive failure")

    monkeypatch.setattr(zipfile.ZipFile, "write", fail)
    with pytest.raises(OSError, match="archive failure"):
        Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path))).validate(_request())
    assert not list((tmp_path / "evidence").iterdir())


def test_replay_detects_stale_components_and_reads_legacy_recipes(tmp_path):
    settings = Settings(manifest_dir=str(tmp_path))
    result = Orchestrator(CATALOG, settings).validate(_request())
    path = Path(result.evidence_path) / "replay.json"
    recipe = json.loads(path.read_text())
    recipe["component_sha256"]["parser"] = "changed"
    path.write_text(json.dumps(recipe))
    replay = replay_evidence(path, CATALOG, settings)
    assert replay.matches and replay.artifacts_match
    assert replay.changed_components == ["parser"]
    del recipe["artifact_sha256"]
    del recipe["component_sha256"]
    path.write_text(json.dumps(recipe))
    with pytest.raises(ValueError, match="requires artifact"):
        replay_evidence(path, CATALOG, settings)
    recipe["schema_version"] = "1.0"
    path.write_text(json.dumps(recipe))
    replay = replay_evidence(path, CATALOG, settings)
    assert replay.matches and replay.artifacts_match is None
    assert replay.changed_components is None


def test_repeated_expected_payloads_preserve_multiplicity_without_guessing_control(tmp_path):
    from replicant.validation.receipt import fingerprint, reconcile

    orch = Orchestrator(CATALOG, Settings(benign_marker=True))
    first = orch.build_plan(_request()).events[0]
    events = [first, first.model_copy(update={"control": "negative"})]
    payload = orch.render_line(first, run_id="RUN-A")
    path = tmp_path / "capture.log"
    path.write_text((payload + "\n") * 2)
    source = FileLogSource(path)
    receipt = reconcile(
        source,
        "RUN-A",
        (first.eventtime, first.eventtime),
        [fingerprint(payload)] * 2,
        events,
        orch.validation_contract("REP-011"),
        orch.profile,
    )
    assert receipt.matched == 2 and receipt.duplicates == 0
    lines, links = receipt.sample(source, [0, 1], events)
    assert lines == [payload, payload]
    assert all(link["match"] == "ambiguous" and link["control"] is None for link in links)
    assert all(link["family"] is None for link in links)
