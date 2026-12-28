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
"""Enforce reviewed expectations on the checkout's synthetic CI outputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import load_catalog
from replicant.core.orchestrator import build_profile
from replicant.entities.model import EntityModel
from replicant.evidence.pack import component_digests
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.contract import load_contracts
from tools import regression, specificity
from tools.evidence_json import load_evidence

TOOLS = Path(__file__).parent
Count = Annotated[int, Field(gt=0)]
TRANSPORT = {"syslog", "receiver", "receipt"}
CONTROL = ("control_present", "control_separated", "negative_control")


class Plan(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    events: Count
    plan_sha256: regression.Digest
    plan_sha256_py311: regression.Digest | None = None
    unmeasured: list[Literal["control_present", "control_separated", "negative_control"]]

    def expected_digest(self) -> str:
        # Python 3.12 changed float summation. REP-023 has one different timestamp.
        if sys.version_info[:2] == (3, 11) and self.plan_sha256_py311 is not None:
            return self.plan_sha256_py311
        return self.plan_sha256


class Policy(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    smoke_sha256: regression.Digest
    field_counts: dict[str, dict[str, Count]]
    plans: dict[str, Plan]


def evaluate(root: Path, *, require_receipts: bool = False) -> dict[str, Any]:
    raw = (TOOLS / "quality_policy.json").read_bytes()
    policy = Policy.model_validate(load_evidence(raw))
    smoke = regression.Suite.model_validate(
        yaml.load((TOOLS / "regression.yaml").read_bytes(), Loader=regression._SuiteLoader)
    )
    definitions = load_catalog(TECHNIQUE_CATALOG)
    catalog = regression.catalog_suite(definitions)
    differences = []
    if regression._suite_digest(smoke) != policy.smoke_sha256:
        differences.append("smoke suite requirements changed")
    if set(policy.plans) != {case.technique for case in catalog.cases}:
        differences.append("catalog membership changed")
    if set(policy.field_counts) != {c.id for c in smoke.cases if c.require_fields}:
        differences.append("smoke field requirements changed")

    cases = {}
    digests = {}
    suites = {"smoke": smoke, "catalog": catalog}
    receipt_events = None
    if require_receipts:
        suites["receipts"] = regression.catalog_suite(definitions, tier="ingest")
    # A plan and receipt from the same old checkout can agree with one another.
    # Resolve their expected identities independently, using the evidence writer.
    contracts = load_contracts(definitions)
    entities = EntityModel.build()
    profiles = {v: build_profile(Settings(vendor=v)) for v in VENDORS}
    seen_runs: set[str] = set()
    for name, suite in suites.items():
        digest, rows = regression._read_baseline(root / name / "results.json", suite)
        if name == "receipts":
            receipt_events = sum(row.events for row in rows.values())
        cases[name] = len(rows)
        digests[name] = digest
        for key, row in rows.items():
            if row.run_id in seen_runs:
                raise ValueError("reused observation")
            seen_runs.add(row.run_id)
            case = row.case
            technique = definitions.by_id(case.technique)
            current = component_digests(
                technique,
                contracts.by_id(case.technique),
                profiles[case.vendor],
                entities,
                ingest=case.tier == "ingest",
            )
            if row.rule_id != technique.ndr_rule:
                differences.append(f"{name}/{key} checkout rule ID changed")
            for component in sorted(current):
                if row.component_sha256.get(component) != current[component]:
                    differences.append(f"{name}/{key} checkout component changed: {component}")
            if row.component_sha256.keys() - current.keys():
                differences.append(f"{name}/{key} unexpected component fingerprints")
            reference = policy.plans.get(case.technique)
            if not reference:
                differences.append(f"{key} has no reviewed plan")
                continue
            if row.events != reference.events:
                differences.append(f"{key} event count changed")
            if row.plan_sha256 != reference.expected_digest():
                differences.append(f"{key} plan digest changed")
            for field in CONTROL:
                expected = "not_run" if field in reference.unmeasured else "pass"
                if row.dimensions[field] != expected:
                    differences.append(f"{key} {field} changed")
            if row.case.tier == "ingest" and not TRANSPORT.issubset(row.component_sha256):
                differences.append(f"{key} missing receipt fingerprints")
            if name == "smoke":
                counts = {k: c.checked for k, c in row.field_coverage.items()}
                if counts != policy.field_counts.get(key, {}):
                    differences.append(f"{key} field coverage changed")

    # Score raw numeric exports again. A passing exercise includes deliberate failures.
    _, truth, events = specificity._fixture(1337)
    alert = specificity._comparison(
        truth,
        events,
        root / "cadence/reference.json",
        root / "cadence/unchanged.json",
        max_missed_positives=0,
        max_false_alerts=6,
    )
    if alert["verdict"] == "inconclusive":
        raise ValueError("incomplete synthetic benchmark")
    if alert["verdict"] != "no_regression":
        differences.append("REP-001 alert comparison or limit failed")
    return dict(
        schema="replicant-quality-gate-1",
        python=f"{sys.version_info.major}.{sys.version_info.minor}",
        detection="not_run",
        verdict="blocked" if differences else "pass",
        cases=cases,
        receipt_events=receipt_events,
        differences=differences,
        policy_sha256=hashlib.sha256(raw).hexdigest(),
        results_sha256=digests,
        export_sha256=alert["export_sha256"],
        alerts=alert["candidate_checks"],
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path, help="newly generated CI output directory")
    cli.add_argument("--require-receipts", action="store_true", help="require full TCP catalog")
    args = cli.parse_args()
    try:
        report = evaluate(args.directory, require_receipts=args.require_receipts)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        OverflowError,
        yaml.YAMLError,
    ):
        report = dict(
            verdict="inconclusive",
            detection="not_run",
            reason="check policy, requested suites, unique runs and complete numeric exports",
        )
    print(json.dumps(report, indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
