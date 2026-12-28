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
"""Compare complete low-preset CEF layouts to a reviewed local baseline without sending."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import event_epoch, parse_cef_line
from tools.evidence_json import load_evidence
from tools.review_inputs import Once, ReviewInputError, read_reviewed, review_options

BASELINE = Path(__file__).with_name("cef_schema.json")
Shape = tuple[tuple[str, str], ...]
Groups = dict[str, Counter[Shape]]
Case = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z]+/REP-[0-9]+/[A-Za-z0-9_-]+:[A-Za-z0-9_-]+@[A-Za-z0-9_-]+$"),
]
Key = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_]+$")]
Count = Annotated[int, Field(gt=0)]
Kind = Annotated[
    str,
    StringConstraints(
        pattern=r"^(uint|text|blank|ipv4|ipv6|seconds|milliseconds|invalid_time|literal:.+|label:.+)$"
    ),
]
CONSTANTS = {
    "cef_version",
    "device_vendor",
    "device_version",
    "device_product",
    "signature_id",
    "act",
    "FTNTFGTaction",
}
LABEL = re.compile(r"c[ns][0-9]+Label")


class Layout(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    fields: dict[Key, Kind] = Field(min_length=1)
    groups: dict[Case, Count] = Field(min_length=1)


class Baseline(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    version: Literal["replicant-cef-schema-1"]
    seed: int = Field(ge=1337, le=1337)
    intensity: Literal["low"]
    controls: Literal["both"]
    layouts: list[Layout] = Field(min_length=1)

    def expand(self) -> Groups:
        groups: Groups = defaultdict(Counter)
        seen = set()
        for layout in self.layouts:
            shape = tuple(sorted(layout.fields.items()))
            if shape in seen:
                raise ValueError("duplicate layout")
            seen.add(shape)
            for group, count in layout.groups.items():
                groups[group][shape] = count
        return groups


def _baseline(path: Path, expected: str | None) -> tuple[Baseline, str]:
    raw, digest = read_reviewed(path, expected)
    return Baseline.model_validate(load_evidence(raw)), digest


def read_baseline(path: Path) -> Baseline:
    baseline, _ = _baseline(path, None)
    baseline.expand()
    return baseline


def _kind(key: str, value: str, record: dict[str, str], expected_time: int) -> str:
    if not value.strip():
        return "blank"
    if LABEL.fullmatch(key):
        return "label:" + value
    if key in CONSTANTS:
        return "literal:" + value
    if key in {"FTNTFGTeventtime", "rt", "eventtime"}:
        try:
            if event_epoch(record) == expected_time:
                return "milliseconds" if record["device_vendor"] == "Check Point" else "seconds"
        except ValueError:
            pass
        return "invalid_time"
    if value.isascii() and value.isdecimal():
        return "uint"
    if "." in value or ":" in value:
        try:
            return "ipv" + str(ip_address(value).version)
        except ValueError:
            pass
    return "text"


def capture() -> Baseline:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    renderers = {v: Orchestrator(catalog, Settings(vendor=v)) for v in VENDORS}
    layouts: dict[Shape, Counter[str]] = defaultdict(Counter)
    for technique in catalog.techniques:
        request = RunRequest(
            technique_id=technique.id, seed=1337, intensity="low", controls="both", no_send=True
        )
        plan = renderers["fortigate"].build_plan(request)
        if not plan.events or plan.truncated:
            raise ValueError("incomplete plan")
        for vendor, orch in renderers.items():
            for event in plan.events:
                record = parse_cef_line(orch.render_line(event))
                shape = tuple(
                    sorted((k, _kind(k, v, record, event.eventtime)) for k, v in record.items())
                )
                group = f"{vendor}/{technique.id}/{event.log_type}:{event.subtype}@{event.action}"
                layouts[shape][group] += 1
    return Baseline(
        version="replicant-cef-schema-1",
        seed=1337,
        intensity="low",
        controls="both",
        layouts=[
            Layout(fields=dict(shape), groups=dict(sorted(groups.items())))
            for shape, groups in sorted(layouts.items())
        ],
    )


def _columns(histogram: Counter[Shape]) -> dict[str, Counter[str]]:
    columns: dict[str, Counter[str]] = defaultdict(Counter)
    for shape, count in histogram.items():
        for key, kind in shape:
            columns[key][kind] += count
    return columns


def compare(expected: Groups, actual: Groups) -> list[dict[str, Any]]:
    differences = []
    for group in sorted(expected.keys() | actual.keys()):
        before = expected.get(group, Counter())
        after = actual.get(group, Counter())
        if before == after:
            continue
        if not before or not after or before.total() != after.total():
            kind = "row_count"
            if not before or not after:
                kind = "added_group" if after else "removed_group"
            differences.append(
                dict(group=group, kind=kind, before=before.total(), after=after.total())
            )
        if not before or not after:
            continue
        old, new = _columns(before), _columns(after)
        if old == new:
            # Marginal counts can agree even when fields no longer occur together.
            differences.append(dict(group=group, kind="combination"))
        for key in sorted(old.keys() | new.keys()):
            left, right = old.get(key, Counter()), new.get(key, Counter())
            if left == right:
                continue
            if not left or not right:
                kind = "added" if right else "removed"
            elif left.keys() == right.keys():
                kind = "presence"
            elif LABEL.fullmatch(key):
                kind = "label"
            elif key in CONSTANTS:
                kind = "literal"
            else:
                kind = "type"
            differences.append(
                dict(group=group, kind=kind, field=key, before=dict(left), after=dict(right))
            )
    return differences


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--baseline", action=Once, type=Path, default=BASELINE)
    cli.add_argument(
        "--write-candidate", action=Once, type=Path, help="Also save observed layouts to a new file"
    )
    try:
        args = review_options(cli)
        baseline, digest = _baseline(args.baseline, args.expect_sha256)
        expected = baseline.expand()
        candidate = capture()
        actual = candidate.expand()
        differences = compare(expected, actual)
        result: dict[str, Any] = dict(
            baseline_sha256=digest,
            schema="replicant-cef-drift-1",
            seed=candidate.seed,
            intensity=candidate.intensity,
            groups=len(actual),
            events=sum(g.total() for g in actual.values()),
            verdict="drift" if differences else "match",
            differences=differences,
        )
        if args.write_candidate:
            raw = (candidate.model_dump_json(indent=2) + "\n").encode("utf-8")
            with args.write_candidate.open("xb") as out:
                out.write(raw)
            result["candidate_sha256"] = hashlib.sha256(raw).hexdigest()
    except ReviewInputError as exc:
        result = dict(verdict="inconclusive", reason=str(exc))
    except (KeyError, OSError, ValueError, OverflowError):
        result = dict(
            verdict="inconclusive", reason="Check the baseline, render and new candidate path."
        )
    print(json.dumps(dict(result, delivery="not_run", detection="not_run"), indent=2))
    return {"match": 0, "drift": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
