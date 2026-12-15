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
"""Run seeded plan and TCP loopback cases from a checkout, with JSON and JUnit output."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree as ET

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, Intensity, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from replicant.validation.verdict import ValidationResult


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    technique: str = Field(pattern=r"^REP-[0-9]{3}$")
    vendor: str
    intensity: Intensity
    seed: int = Field(ge=0)
    tier: Literal["plan", "ingest"]
    expected_events: int | None = Field(default=None, gt=0)
    require_checks: list[str] = Field(default_factory=list)
    require_fields: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _selectors(self) -> Case:
        for selector in self.require_fields:
            if not re.fullmatch(r"(?:[a-z0-9_-]+:[a-z0-9_-]+/)?[A-Za-z0-9_]+", selector):
                raise ValueError("require_fields expects a CEF key or log_type:subtype/key")
        return self


class Suite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal[1]
    cases: list[Case] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def _validate(self) -> Suite:
        if len({c.id for c in self.cases}) != len(self.cases):
            raise ValueError("case IDs must be unique")
        catalog = load_catalog(TECHNIQUE_CATALOG)
        for case in self.cases:
            if case.vendor not in VENDORS or case.technique not in {
                t.id for t in catalog.techniques
            }:
                raise ValueError(f"{case.id} has an unknown technique or vendor")
        return self


def catalog_suite(catalog: Catalog) -> Suite:
    return Suite(
        version=1,
        cases=[
            Case(
                id=f"{t.id}-{vendor}",
                technique=t.id,
                vendor=vendor,
                intensity="low",
                seed=1337,
                tier="plan",
            )
            for t in catalog.techniques
            for vendor in VENDORS
        ],
    )


def _families(path: Path, result: ValidationResult) -> list[str]:
    """Return logical families in CEF file order. Never pair by sender order on receipt."""
    data = json.loads(path.read_bytes())
    count = result.observed_events
    if (
        data["truncated"] is not False
        or data["original_count"] != count
        or data["sample_count"] != count
        or len(data["events"]) != count
    ):
        return []
    if result.tier == "plan":
        if data["source"] != "plan":
            return []
        return [f"{event['log_type']}:{event['subtype']}" for event in data["events"]]
    links = data.get("links")
    if data["source"] != "received_cef" or not isinstance(links, list) or len(links) != count:
        return []
    families = []
    seen: set[int] = set()
    for position, link in enumerate(links):
        if not isinstance(link, dict):
            return []
        index = link.get("plan_index")
        family = link.get("family")
        if (
            link.get("match") != "matched"
            or type(link.get("observed_index")) is not int
            or link["observed_index"] != position
            or type(index) is not int
            or not 0 <= index < result.expected_events
            or index in seen
            or not isinstance(family, str)
            or not family
        ):
            return []
        seen.add(index)
        families.append(family)
    return families


def _field_checks(
    case: Case, result: ValidationResult, evidence: Path
) -> tuple[list[str], dict[str, dict[str, int]]]:
    if not case.require_fields:
        return [], {}
    selectors = {key: key.rpartition("/") for key in case.require_fields}
    families = []
    if any(separator for _, separator, _ in selectors.values()):
        families = _families(evidence / "telemetry.json", result)
        if not families:
            return ["family coverage requires unsampled telemetry and unique row links"], {}

    coverage = {key: {"checked": 0, "missing": 0} for key in selectors}
    rows = 0
    with (evidence / "telemetry.cef").open(encoding="utf-8") as stream:
        for rows, line in enumerate(stream, 1):
            if rows > result.observed_events:
                break
            fields = parse_cef_line(line)
            for key, (family, _, name) in selectors.items():
                if family and family != families[rows - 1]:
                    continue
                counts = coverage[key]
                counts["checked"] += 1
                if not fields.get(name, "").strip():
                    counts["missing"] += 1
                    counts.setdefault("first_missing_line", rows)
    if not rows or rows != result.observed_events:
        return ["full field coverage requires unsampled telemetry"], {}

    changes = []
    for key, counts in coverage.items():
        if not counts["checked"]:
            changes.append(f"{key} required but no rows in this family")
        elif counts["missing"]:
            changes.append(
                f"telemetry.cef line {counts['first_missing_line']} missing {key} "
                f"({counts['missing']}/{counts['checked']} rows missing)"
            )
    return changes, coverage


def _diff(case: Case, result: ValidationResult) -> list[str]:
    changes = []
    if result.verdict.value != "pass":
        changes.append(f"verdict expected pass, observed {result.verdict.value}")
    if case.expected_events is not None and case.expected_events != result.observed_events:
        changes.append(f"events expected {case.expected_events}, observed {result.observed_events}")
    checks = {check.id: check for check in result.checks}
    for check in result.checks:
        if check.status == "fail":
            changes.append(f"{check.id} expected {check.expected}, observed {check.observed}")
    for key in case.require_checks:
        if key not in checks or checks[key].status == "not_run":
            changes.append(f"{key} was required but unmeasured")
    return changes


def _case(case: Case, catalog: Catalog, directory: Path) -> dict[str, Any]:
    orch = Orchestrator(
        catalog, Settings(vendor=case.vendor, manifest_dir=str(directory / "manifests"))
    )
    result = orch.validate(
        RunRequest(
            technique_id=case.technique, seed=case.seed, intensity=case.intensity, no_send=True
        ),
        tier=case.tier,
        ingest_transport="tcp",
        evidence_root=directory / "evidence",
    )
    if not result.evidence_path:
        raise ValueError("no evidence path")
    evidence = Path(result.evidence_path)
    replay = json.loads((evidence / "replay.json").read_bytes())
    changes = _diff(case, result)
    field_changes, coverage = _field_checks(case, result, evidence)
    changes.extend(field_changes)
    return dict(
        status="fail" if changes else "pass",
        differences=changes,
        field_coverage=coverage,
        run_id=result.run_id,
        verdict=result.verdict.value,
        dimensions=result.dimensions,
        events=result.observed_events,
        evidence=str(evidence.relative_to(directory)),
        plan_sha256=replay["plan_sha256"],
        component_sha256=replay.get("component_sha256", {}),
        rule_id=catalog.by_id(case.technique).ndr_rule,
        rule_revision=None,
    )


def run(suite: Suite, directory: Path) -> int:
    directory.mkdir(parents=True, exist_ok=False)
    catalog = load_catalog(TECHNIQUE_CATALOG)
    results = []
    junit = ET.Element("testsuite", name="replicant-offline", tests=str(len(suite.cases)))
    failures = errors = 0
    for case in suite.cases:
        node = ET.SubElement(
            junit, "testcase", name=case.id, classname=f"{case.vendor}.{case.technique}"
        )
        try:
            row = _case(case, catalog, directory)
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            row = dict(status="error", differences=[f"{type(exc).__name__}: {exc}"])
            errors += 1
        if row["status"] != "pass":
            tag = "error" if row["status"] == "error" else "failure"
            failures += int(tag == "failure")
            ET.SubElement(node, tag, message=row["differences"][0]).text = "\n".join(
                row["differences"]
            )
        if row.get("evidence"):
            ET.SubElement(node, "system-out").text = row["evidence"]
        results.append({"case": case.model_dump(), **row})
        print(case.id, row["status"], *row["differences"], file=sys.stderr)
    junit.set("errors", str(errors))
    junit.set("failures", str(failures))
    ET.ElementTree(junit).write(directory / "junit.xml", encoding="utf-8", xml_declaration=True)
    report = dict(
        schema=1,
        scope="Local plan or loopback only. Rule execution is unmeasured.",
        suite_sha256=hashlib.sha256(suite.model_dump_json().encode()).hexdigest(),
        errors=errors,
        failures=failures,
        results=results,
    )
    (directory / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 1 if failures else 2 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--suite", type=Path)
    choice.add_argument(
        "--catalog", action="store_true", help="low preset on every vendor, plan only"
    )
    parser.add_argument("--out", type=Path, required=True, help="new evidence directory")
    args = parser.parse_args()
    try:
        suite = (
            catalog_suite(load_catalog(TECHNIQUE_CATALOG))
            if args.catalog
            else Suite.model_validate(yaml.safe_load(args.suite.read_bytes()))
        )
        return run(suite, args.out)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        print(exc, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
