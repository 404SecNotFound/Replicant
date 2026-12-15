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
"""Join loopback evidence to rendered payloads without retaining the whole capture in RAM."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any

from replicant.core.models import EventRecord
from replicant.profiles.base import VendorProfile
from replicant.validation.contract import ValidationContract
from replicant.validation.sources.file import FileLogSource


def fingerprint(payload: str) -> bytes:
    return hashlib.sha256(payload.encode("utf-8")).digest()


@dataclass
class Receipt:
    run_id: str
    observed: int = 0
    matched: int = 0
    duplicates: int = 0
    unexpected: int = 0
    invalid: int = 0
    reordered: int = 0
    errors: Counter[str] = field(default_factory=Counter)
    # Offset in the local capture, sender index if unambiguous, and match state.
    positions: list[tuple[int, int | None, str]] = field(default_factory=list)

    def sample(
        self, source: FileLogSource, indices: list[int], events: list[EventRecord]
    ) -> tuple[list[str], list[dict[str, Any]]]:
        lines: list[str] = []
        links: list[dict[str, Any]] = []
        with source.path.open("rb") as stream:
            for index in indices:
                offset, expected, state = self.positions[index]
                stream.seek(offset)
                line = stream.readline().decode("utf-8", errors="replace").rstrip("\r\n")
                lines.append(line[line.index("CEF:") :])
                event = events[expected] if expected is not None else None
                links.append(
                    {
                        "observed_index": index,
                        "match": state,
                        "plan_index": expected,
                        "control": event.control if event else None,
                        "family": f"{event.log_type}:{event.subtype}" if event else None,
                    }
                )
        return lines, links


def _valid(logical: str, value: str) -> bool:
    if not value.strip():
        return False
    try:
        if logical in {"src", "dst", "FTNTFGTtunnelip"}:
            ip_address(value)
        elif logical == "dpt":
            return 0 <= int(value) <= 65535
        elif logical in {"rt", "cnt", "out", "in", "externalId", "FTNTFGTduration"}:
            return int(value) >= 0
    except ValueError:
        return False
    return True


def reconcile(
    source: FileLogSource,
    run_id: str,
    window: tuple[int, int],
    sent: list[bytes],
    events: list[EventRecord],
    contract: ValidationContract,
    profile: VendorProfile,
) -> Receipt:
    """Consume occurrences, including legitimately repeated payloads, in sender order."""

    remaining: dict[bytes, list[int]] = defaultdict(list)
    for index in reversed(range(len(sent))):
        remaining[sent[index]].append(index)
    ambiguous = {key for key, indices in remaining.items() if len(indices) > 1}
    fields = contract.signal_fields.held + contract.signal_fields.varied
    mappings: dict[tuple[str, str], dict[str, str]] = {}
    receipt = Receipt(run_id)
    highest = -1
    for offset, payload, record, error in source.rows(run_id, window):
        if not payload:
            receipt.invalid += 1
            receipt.errors[error or "unparseable"] += 1
            continue
        receipt.observed += 1
        if error:
            receipt.invalid += 1
            receipt.errors[error] += 1
            receipt.positions.append((offset, None, "invalid"))
            continue
        key = fingerprint(payload)
        if key not in remaining:
            receipt.unexpected += 1
            receipt.positions.append((offset, None, "unexpected"))
            continue
        if not remaining[key]:
            receipt.duplicates += 1
            receipt.positions.append((offset, None, "duplicate"))
            continue
        index = remaining[key].pop()
        receipt.matched += 1
        if index < highest:
            receipt.reordered += 1
        highest = max(highest, index)
        event = events[index]
        family = (event.log_type, event.subtype)
        if family not in mappings:
            native = {}
            for logical in fields:
                name = profile.detection_field_name(
                    logical, log_type=event.log_type, subtype=event.subtype
                )
                if name is not None:
                    native[logical] = name
            mappings[family] = native
        failed = False
        for logical, name in mappings[family].items():
            # A configuration path belongs to a change, never to the preceding login.
            if logical == "FTNTFGTcfgpath" and event.action == "login":
                continue
            value = record.get(name, "")
            # Fingerprints establish byte equality. A sender can still emit the
            # wrong identifier or reuse a custom numeric slot for another role.
            wrong_session = logical == "externalId" and (
                value != str(event.session_id)
                or (name == "cn1" and record.get("cn1Label") != "SessionID")
            )
            if wrong_session or not _valid(logical, value):
                receipt.errors[f"{event.log_type}:{event.subtype}/{name}"] += 1
                failed = True
        if failed:
            receipt.invalid += 1
        if key in ambiguous:
            receipt.positions.append((offset, None, "ambiguous"))
        else:
            receipt.positions.append((offset, index, "matched"))
    return receipt
