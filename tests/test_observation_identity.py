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
"""Exercise ambiguous record identities at the sources and through the receiver."""

import json
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.receiver import LocalSyslogReceiver
from replicant.validation.sources.file import FileLogSource, FixtureSource, parse_cef_line

CATALOG = load_catalog(TECHNIQUE_CATALOG)
REQUEST = RunRequest(technique_id="REP-011", intensity="low", seed=7, no_send=True)
VENDORS = ["fortigate", "paloalto", "checkpoint"]


def line(vendor):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, benign_marker=True))
    event = orch.build_plan(REQUEST).events[0]
    return orch.render_line(event.model_copy(update={"eventtime": 10}), run_id="RUN-A")


@pytest.mark.parametrize("vendor", VENDORS)
@pytest.mark.parametrize("field", ["src", "flexString1", "device_vendor", "severity", "name"])
def test_ambiguous_payload_cannot_supply_a_field_or_header(tmp_path, vendor, field):
    original = line(vendor)
    modified = original + f" {field}=private-test"
    with pytest.raises(ValueError, match="duplicate") as error:
        parse_cef_line(modified)
    assert "private-test" not in str(error.value)
    path = tmp_path / "capture.log"
    valid = original + r" extraText=some text src\=literal flexString1\=value"
    path.write_text(modified + "\n" + valid + "\n")
    observed = FileLogSource(path).fetch("RUN-A", (10, 10))
    assert len(observed.undetermined) == 1 and "private-test" not in observed.undetermined[0]
    assert observed.raw_lines == [valid]
    assert observed.records[0]["extraText"] == "some text src=literal flexString1=value"


@pytest.mark.parametrize("vendor", VENDORS)
@pytest.mark.parametrize("change", ["alias", "wrong-native", "repeated", "non-decimal"])
def test_native_time_cannot_be_replaced_by_a_second_clock(tmp_path, vendor, change):
    original = line(vendor)
    key = "FTNTFGTeventtime" if vendor == "fortigate" else "rt"
    clock = key + ("=10000" if vendor == "checkpoint" else "=10")
    assert clock in original
    modified = {
        "alias": original + " eventtime=11",
        "wrong-native": original.replace(clock, "eventtime=11"),
        "repeated": original + " " + clock,
        "non-decimal": original.replace(clock, clock.replace("=1", "=1_")),
    }[change]
    path = tmp_path / "capture.log"
    path.write_text(modified + "\n")
    observed = FileLogSource(path).fetch("RUN-A", (10, 11))
    assert not observed.records and len(observed.undetermined) == 1
    if change != "repeated":
        observed = FixtureSource([parse_cef_line(modified)]).fetch("RUN-A", (10, 11))
        assert not observed.records and len(observed.undetermined) == 1


def test_unexpected_fractional_milliseconds_cannot_be_truncated(tmp_path):
    path = tmp_path / "capture.log"
    row = line("checkpoint").replace("rt=10000", "rt=10001")
    path.write_text(row)
    for source in [FileLogSource(path), FixtureSource([parse_cef_line(row)])]:
        observed = source.fetch("RUN-A", (10, 10))
        assert not observed.records and observed.undetermined


@pytest.mark.parametrize("value", [True, 1.5, "0_1", "１", float("inf")])
def test_fixture_requires_integral_seconds(value):
    observed = FixtureSource([{"eventtime": value, "run_id": "RUN-A"}]).fetch("RUN-A", (1, 1))
    assert not observed.records and observed.undetermined


@pytest.mark.parametrize("run_id", ["RUN-A", "RUN-B"])
def test_fixture_cannot_attribute_one_event_to_two_runs(run_id):
    event = {"eventtime": 10, "run_id": "RUN-A", "flexString1": "RUN-B"}
    observed = FixtureSource([event]).fetch(run_id, (10, 10))
    assert not observed.records and observed.undetermined


@pytest.mark.parametrize("field", ["run_id", "eventtime"])
def test_json_fixture_does_not_overwrite_evidence(tmp_path, field):
    path = tmp_path / "fixture.json"
    path.write_text('[{"' + field + '":"private-test","run_id":"RUN-A","eventtime":10}]')
    with pytest.raises(ValueError, match="duplicate") as error:
        FixtureSource(path)
    assert "private-test" not in str(error.value)


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_extra_conflicting_marker_cannot_hide_a_corrupt_row(tmp_path, transport, monkeypatch):
    close = LocalSyslogReceiver.close

    def append_conflict(receiver):
        close(receiver)
        first = receiver.path.read_text().splitlines()[0]
        with receiver.path.open("a") as stream:
            stream.write(first + " flexString1=RUN-OTHER\n")

    monkeypatch.setattr(LocalSyslogReceiver, "close", append_conflict)
    result = Orchestrator(CATALOG, Settings(manifest_dir=str(tmp_path))).validate(
        REQUEST, tier="ingest", ingest_transport=transport
    )
    assert result.dimensions["delivery"] == "fail_no_events"
    assert result.observed_events == 2
    check = next(c for c in result.checks if c.id == "ingest-fields")
    assert check.status == "fail" and "invalid=1" in check.observed
    assert "RUN-OTHER" not in check.observed
    sample = json.loads((Path(result.evidence_path) / "telemetry.json").read_bytes())
    assert len(sample["events"]) == len(sample["links"]) == 2


def test_fixture_list_of_pairs_cannot_silently_become_a_record(tmp_path):
    path = tmp_path / "fixture.json"
    path.write_text('[[["run_id","RUN-B"],["run_id","RUN-A"],["eventtime",10]]]')
    with pytest.raises(ValueError, match="objects"):
        FixtureSource(path)
