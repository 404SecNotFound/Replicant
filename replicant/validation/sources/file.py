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
"""Deterministic JSON-fixture and CEF-file telemetry sources."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from replicant.validation.sources.base import Observation

_FIELD_START = re.compile(r"(?:^| )([A-Za-z0-9_]+)=")


def _unescape(value: str) -> str:
    output: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            output.append({"n": "\n", "r": "\r"}.get(char, char))
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            output.append(char)
    if escaped:
        output.append("\\")
    return "".join(output)


def _split_header(payload: str) -> tuple[list[str], str]:
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in payload:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "|" and len(fields) < 7:
            fields.append(_unescape("".join(current)))
            current = []
            continue
        current.append(char)
    if len(fields) != 7:
        raise ValueError("CEF payload does not contain seven header separators")
    return fields, "".join(current)


def parse_cef_line(line: str) -> dict[str, str]:
    """Parse one syslog-framed or bare CEF line into header and extension fields."""

    offset = line.find("CEF:")
    if offset < 0:
        raise ValueError("line contains no CEF payload")
    header, extension = _split_header(line[offset:].rstrip("\r\n"))
    record = {
        "cef_version": header[0].removeprefix("CEF:"),
        "device_vendor": header[1],
        "device_product": header[2],
        "device_version": header[3],
        "signature_id": header[4],
        "name": header[5],
        "severity": header[6],
    }
    matches = list(_FIELD_START.finditer(extension))
    for index, match in enumerate(matches):
        value_start = match.end()
        value_end = matches[index + 1].start() if index + 1 < len(matches) else len(extension)
        key = match.group(1)
        if key in record:
            # Includes collisions with the header. Never let a second marker
            # hide a malformed row from the receiver's run filter.
            raise ValueError("duplicate CEF field")
        record[key] = _unescape(extension[value_start:value_end].rstrip())
    return record


def event_epoch(record: Mapping[str, Any]) -> int:
    """Normalize catalog renderer timestamps to seconds, without guessing by magnitude."""

    keys = {"eventtime", "rt", "FTNTFGTeventtime"}.intersection(record)
    if len(keys) != 1:
        raise ValueError("missing or ambiguous event time")
    key = keys.pop()
    vendor = record.get("device_vendor")
    if vendor is None:
        # Standalone fixtures can supply Unix seconds without a CEF header.
        if key == "rt":
            raise ValueError("unknown rt units")
    elif not (
        (vendor == "Fortinet" and key == "FTNTFGTeventtime")
        or (vendor in ("Palo Alto Networks", "Check Point") and key == "rt")
    ):
        raise ValueError("unsupported renderer timestamp")

    value = record[key]
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError("invalid event time")
    if vendor == "Check Point":
        seconds, remainder = divmod(value, 1000)
        if remainder:
            raise ValueError("synthetic event time must represent whole seconds")
        return seconds
    return value


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field in fixture")
    return fields


class FixtureSource:
    """A deterministic source backed by a JSON list or in-memory mappings."""

    name = "fixture"

    def __init__(self, events: str | Path | Sequence[Mapping[str, Any]]) -> None:
        if isinstance(events, (str, Path)):
            loaded = json.loads(Path(events).read_bytes(), object_pairs_hook=_unique_fields)
            if not isinstance(loaded, list) or not all(isinstance(item, dict) for item in loaded):
                raise ValueError("fixture must contain a JSON list of objects")
            self._events = [dict(item) for item in loaded]
        else:
            self._events = [dict(item) for item in events]

    def fetch(self, run_id: str, window: tuple[int, int]) -> Observation:
        start, end = window
        records: list[dict[str, str]] = []
        undetermined: list[str] = []
        for number, event in enumerate(self._events, 1):
            identities = [event[k] for k in ("run_id", "flexString1") if k in event]
            if run_id not in identities:
                continue
            if any(value != run_id for value in identities):
                undetermined.append(f"event {number}: conflicting run markers")
                continue
            try:
                timestamp = event_epoch(event)
            except (TypeError, KeyError, ValueError):
                undetermined.append(f"event {number}: missing or invalid event time")
                continue
            if start <= timestamp <= end:
                records.append({str(key): str(value) for key, value in event.items()})
        return Observation(
            source=self.name,
            run_id=run_id,
            window=window,
            records=records,
            undetermined=undetermined,
        )


class FileLogSource:
    """Read newline-delimited CEF records captured by a local syslog receiver."""

    name = "file-log"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def rows(
        self, run_id: str, window: tuple[int, int]
    ) -> Iterator[tuple[int, str, dict[str, str], str | None]]:
        """Yield a byte offset, CEF, parsed fields and any rejection reason per capture row."""

        start, end = window
        offset = 0
        with self.path.open("rb") as stream:
            for raw in stream:
                position, offset = offset, offset + len(raw)
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                try:
                    record = parse_cef_line(line)
                except ValueError as exc:
                    yield position, "", {}, str(exc)
                    continue
                if (
                    record.get("flexString1Label") != "ReplicantSynthetic"
                    or record.get("flexString1") != run_id
                ):
                    continue
                payload = line[line.index("CEF:") :]
                try:
                    timestamp = event_epoch(record)
                except (TypeError, KeyError, ValueError):
                    yield position, payload, record, "missing or invalid event time"
                    continue
                error = None if start <= timestamp <= end else "outside observation window"
                yield position, payload, record, error

    def fetch(self, run_id: str, window: tuple[int, int]) -> Observation:
        observation = Observation(source=self.name, run_id=run_id, window=window)
        for offset, line, record, error in self.rows(run_id, window):
            if error:
                if error != "outside observation window":
                    observation.undetermined.append(f"byte {offset}: {error}")
                continue
            observation.records.append(record)
            observation.raw_lines.append(line)
        return observation
