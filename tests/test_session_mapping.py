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
"""Keep planned session identifiers separate from unrelated custom slot values."""

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.mapping import build_mapping
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.receipt import fingerprint, reconcile
from replicant.validation.sources.file import FileLogSource, parse_cef_line

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def build(technique, vendor="paloalto"):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, benign_marker=True))
    request = RunRequest(
        technique_id=technique, seed=1337, intensity="low", controls="both", no_send=True
    )
    return orch, orch.build_plan(request).events


@pytest.mark.parametrize("technique", ["REP-043", "REP-016", "REP-020", "REP-018", "REP-028"])
def test_custom_slot_represents_a_session_only_with_session_label(technique):
    orch, events = build(technique)
    for event in events:
        row = parse_cef_line(orch.render_line(event))
        key = orch.profile.detection_field_name(
            "externalId", log_type=event.log_type, subtype=event.subtype
        )
        if event.log_type == "event":
            assert row.get("cn1Label") in (None, "Sequence", "TunnelID")
            assert key is None
        else:
            assert key == "cn1" and row["cn1Label"] == "SessionID"
            assert row[key] == str(event.session_id)


@pytest.mark.parametrize(
    "vendor,native", [("fortigate", "externalId"), ("paloalto", "cn1"), ("checkpoint", None)]
)
def test_mixed_stream_evidence_uses_only_session_keys(vendor, native):
    orch, _ = build("REP-043", vendor)
    text = build_mapping(CATALOG.by_id("REP-043"), orch.profile)
    for family in ("traffic:forward", "utm:ips"):
        expected = f"`{native}`" if native else "unavailable"
        assert f"| `externalId` | `{family}` | {expected} |" in text


@pytest.mark.parametrize(
    "vendor,field,fault",
    [
        ("paloalto", "cn1", "wrong_label"),
        ("paloalto", "cn1", "missing_label"),
        ("paloalto", "cn1", "changed"),
        ("fortigate", "externalId", "changed"),
        ("paloalto", "cn1", None),
        ("fortigate", "externalId", None),
    ],
)
def test_exact_sender_and_receiver_match_still_requires_session_identity(
    tmp_path, vendor, field, fault
):
    orch, events = build("REP-043", vendor)
    event = next(e for e in events if e.subtype == "ips")
    payload = orch.render_line(event, run_id="RUN-A")
    if fault == "changed":
        payload = payload.replace(f" {field}={event.session_id} ", f" {field}=987654321 ")
    if fault == "wrong_label":
        payload = payload.replace("cn1Label=SessionID", "cn1Label=TunnelID")
    if fault == "missing_label":
        payload = payload.replace("cn1Label=SessionID ", "")
    path = tmp_path / "capture.log"
    path.write_text(payload + "\n")
    receipt = reconcile(
        FileLogSource(path),
        "RUN-A",
        (event.eventtime, event.eventtime),
        [fingerprint(payload)],
        [event],
        orch.validation_contract("REP-043"),
        orch.profile,
    )
    assert receipt.matched == 1
    assert receipt.invalid == int(bool(fault))
    assert receipt.errors == ({f"utm:ips/{field}": 1} if fault else {})
