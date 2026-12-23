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
"""Run seeded plan and local loopback cases from a checkout, with JSON and JUnit output."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal
from xml.etree import ElementTree as ET

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, Intensity, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.sources.file import parse_cef_line
from replicant.validation.verdict import ValidationResult
from tools.review_inputs import Once


class _SuiteLoader(yaml.SafeLoader):
    """Check keys after resolving YAML merges and before constructing a dictionary."""

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        super().flatten_mapping(node)
        lines: dict[str, int] = {}
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str":
                raise ValueError("suite keys must be strings")
            line = key.start_mark.line + 1
            if key.value in lines:
                raise ValueError(f"duplicate suite key on lines {lines[key.value]} and {line}")
            lines[key.value] = line


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    technique: str = Field(pattern=r"^REP-[0-9]{3}$")
    vendor: str
    intensity: Intensity
    seed: int = Field(ge=0)
    tier: Literal["plan", "ingest"]
    transport: Literal["tcp", "udp"] | None = None
    expected_events: int | None = Field(default=None, gt=0)
    require_checks: list[str] = Field(default_factory=list)
    require_fields: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _selectors(self) -> Case:
        if self.tier == "plan" and self.transport is not None:
            raise ValueError("only ingest cases select a transport")
        if self.tier == "ingest" and self.transport is None:
            self.transport = "tcp"
        for selector in self.require_fields:
            if not re.fullmatch(r"(?:[a-z0-9_-]+:[a-z0-9_-]+/)?[A-Za-z0-9_]+", selector):
                raise ValueError("require_fields expects a CEF key or log_type:subtype/key")
        return self


class Suite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: int = Field(ge=1, le=1)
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


Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Label = Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")]


class _PassingField(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    checked: int = Field(gt=0)
    missing: int = Field(ge=0, le=0)


class _BaselineRow(BaseModel):
    """Use only the frozen measurements. Never open paths from a previous report."""

    model_config = ConfigDict(strict=True)
    case: Case
    run_id: str = Field(pattern=r"^RUN-\d{8}T\d{6}Z-[a-f0-9]{6}$")
    status: Literal["pass"]
    differences: list[str] = Field(max_length=0)
    verdict: Literal["pass"]
    dimensions: dict[Label, Literal["pass", "not_run"]]
    events: int = Field(gt=0)
    field_coverage: dict[str, _PassingField] = Field(default_factory=dict)
    plan_sha256: Digest
    component_sha256: dict[Label, Digest]
    rule_id: str = Field(min_length=1)
    rule_revision: None

    @model_validator(mode="after")
    def _complete(self) -> _BaselineRow:
        required = {
            "technique",
            "contract",
            "renderer",
            "serializer",
            "parser",
            "engine",
            "evaluator",
            "relationships",
        }
        if not required.issubset(self.component_sha256):
            raise ValueError("missing component digest")
        delivery = "pass" if self.case.tier == "ingest" else "not_run"
        if (
            self.dimensions.get("plan") != "pass"
            or self.dimensions.get("delivery") != delivery
            or self.dimensions.get("detection") != "not_run"
            or not {"control_present", "control_separated", "negative_control"}.issubset(
                self.dimensions
            )
            or (self.case.expected_events is not None and self.events != self.case.expected_events)
        ):
            raise ValueError("inconsistent case evidence")
        if set(self.case.require_fields) != self.field_coverage.keys():
            raise ValueError("field measurements differ from requirements")
        # A row belongs to one logical family. Keys in that family share its row count.
        families: dict[str, int] = {}
        for key, counts in self.field_coverage.items():
            family = key.rpartition("/")[0]
            if not family:
                if counts.checked != self.events:
                    raise ValueError("incomplete global field coverage")
            elif families.setdefault(family, counts.checked) != counts.checked:
                raise ValueError("inconsistent family counts")
        if sum(families.values()) > self.events:
            raise ValueError("family counts exceed observed events")
        return self


class _Baseline(BaseModel):
    model_config = ConfigDict(strict=True)
    version: int = Field(alias="schema", ge=1, le=1)
    errors: int = Field(ge=0, le=0)
    failures: int = Field(ge=0, le=0)
    suite_sha256: Digest
    results: list[_BaselineRow] = Field(min_length=1, max_length=500)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate key")
    return record


def _suite_digest(suite: Suite) -> str:
    # Preserve v1 hashes for existing plan/TCP baselines. A suite containing
    # UDP must bind the selected transport to every case.
    if any(case.transport == "udp" for case in suite.cases):
        data = suite.model_dump_json()
    else:
        data = suite.model_dump_json(exclude={"cases": {"__all__": {"transport"}}})
    return hashlib.sha256(data.encode()).hexdigest()


def _read_baseline(path: Path, suite: Suite) -> tuple[str, dict[str, _BaselineRow]]:
    try:
        raw = path.read_bytes()
        report = _Baseline.model_validate(json.loads(raw, object_pairs_hook=_unique_keys))
        original = Suite(version=1, cases=[r.case for r in report.results])
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError("cannot use baseline: supply a complete passing results.json") from exc
    if report.suite_sha256 != _suite_digest(original):
        raise ValueError("baseline suite digest does not match its cases")
    if len({r.run_id for r in report.results}) != len(report.results):
        raise ValueError("baseline contains a repeated run ID")
    old = {c.id: c for c in original.cases}
    new = {c.id: c for c in suite.cases}
    changes = [f"removed {key}" for key in sorted(old.keys() - new.keys())]
    changes.extend(f"added {key}" for key in sorted(new.keys() - old.keys()))
    for key in sorted(old.keys() & new.keys()):
        fields = [
            name for name in Case.model_fields if getattr(old[key], name) != getattr(new[key], name)
        ]
        if fields:
            changes.append(f"{key} changed {', '.join(fields)}")
    if changes:
        raise ValueError("baseline suite differs: " + "; ".join(changes))
    return hashlib.sha256(raw).hexdigest(), {r.case.id: r for r in report.results}


def _baseline_differences(old: _BaselineRow, row: dict[str, Any]) -> list[str]:
    differences = []
    for field in ("plan_sha256", "events", "rule_id"):
        if getattr(old, field) != row[field]:
            differences.append(f"baseline {field} changed")
    for key, counts in old.field_coverage.items():
        current = row["field_coverage"].get(key)
        # Truncated or ambiguous inputs already have a local failure and no counts.
        if current is not None and counts.checked != current["checked"]:
            differences.append(
                f"baseline field {key} checked {counts.checked} -> {current['checked']}"
            )
    for label, before, after in (
        ("component", old.component_sha256, row["component_sha256"]),
        ("dimension", old.dimensions, row["dimensions"]),
    ):
        for name in sorted(before.keys() | after.keys()):
            if before.get(name) != after.get(name):
                detail = f"baseline {label} {name} changed"
                if label == "dimension":
                    detail += f" ({before.get(name, 'absent')} -> {after.get(name, 'absent')})"
                differences.append(detail)
    return differences


def catalog_suite(catalog: Catalog, *, tier: Literal["plan", "ingest"] = "plan") -> Suite:
    return Suite(
        version=1,
        cases=[
            Case(
                id=f"{t.id}-{vendor}",
                technique=t.id,
                vendor=vendor,
                intensity="low",
                seed=1337,
                tier=tier,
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
        ingest_transport=case.transport or "tcp",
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


def run(
    suite: Suite,
    directory: Path,
    baseline: Path | None = None,
    *,
    case_ids: Sequence[str] | None = None,
) -> int:
    baseline_hash = None
    references: dict[str, _BaselineRow] = {}
    # A focused rerun must still match the full reviewed suite.
    if baseline is not None:
        baseline_hash, references = _read_baseline(baseline, suite)
    selection = None
    if case_ids is not None:
        requested = set(case_ids)
        if not requested or len(requested) != len(case_ids):
            raise ValueError("select each --case ID once")
        selected = [case for case in suite.cases if case.id in requested]
        if len(selected) != len(requested):
            raise ValueError("unknown --case ID, use exact IDs from the suite")
        selection = dict(
            source_suite_sha256=_suite_digest(suite),
            total=len(suite.cases),
            selected=[case.id for case in selected],
            omitted=[case.id for case in suite.cases if case.id not in requested],
        )
        print(f"Selected {len(selected)} of {len(suite.cases)} cases", file=sys.stderr)
        suite = Suite(version=suite.version, cases=selected)
    directory.mkdir(parents=True, exist_ok=False)
    catalog = load_catalog(TECHNIQUE_CATALOG)
    results = []
    name = "replicant-offline-selection" if selection else "replicant-offline"
    junit = ET.Element("testsuite", name=name, tests=str(len(suite.cases)))
    failures = errors = 0
    for case in suite.cases:
        node = ET.SubElement(
            junit, "testcase", name=case.id, classname=f"{case.vendor}.{case.technique}"
        )
        try:
            row = _case(case, catalog, directory)
            if references:
                original = references[case.id]
                row["baseline_run_id"] = original.run_id
                row["differences"].extend(_baseline_differences(original, row))
                if row["differences"]:
                    row["status"] = "fail"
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
        suite_sha256=_suite_digest(suite),
        errors=errors,
        failures=failures,
        results=results,
    )
    if selection:
        report["selection"] = selection
    if baseline_hash:
        report["baseline_sha256"] = baseline_hash
    (directory / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 1 if failures else 2 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--suite", action=Once, type=Path)
    choice.add_argument(
        "--catalog", action="store_true", help="low preset on every vendor, plan only"
    )
    choice.add_argument(
        "--catalog-receipts", action="store_true", help="low preset on every vendor, TCP loopback"
    )
    parser.add_argument(
        "--case", action="append", metavar="ID", help="Run only this case ID. Repeat for more."
    )
    parser.add_argument(
        "--out", action=Once, type=Path, required=True, help="new evidence directory"
    )
    parser.add_argument(
        "--baseline",
        action=Once,
        type=Path,
        help="require a match to a trusted passing results.json",
    )
    args = parser.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise ValueError("do not repeat --suite, --out or --baseline")
        suite = (
            catalog_suite(
                load_catalog(TECHNIQUE_CATALOG), tier="ingest" if args.catalog_receipts else "plan"
            )
            if args.catalog or args.catalog_receipts
            else Suite.model_validate(yaml.load(args.suite.read_bytes(), Loader=_SuiteLoader))
        )
        return run(suite, args.out, args.baseline, case_ids=args.case)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        print(exc, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
