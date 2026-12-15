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

from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools import regression, specificity
from tools.evidence_json import load_evidence

TOOLS = Path(__file__).parent
Count = Annotated[int, Field(gt=0)]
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


def evaluate(root: Path) -> dict[str, Any]:
    raw = (TOOLS / "quality_policy.json").read_bytes()
    policy = Policy.model_validate(load_evidence(raw))
    smoke = regression.Suite.model_validate(
        yaml.load((TOOLS / "regression.yaml").read_bytes(), Loader=regression._SuiteLoader)
    )
    catalog = regression.catalog_suite(load_catalog(TECHNIQUE_CATALOG))
    differences = []
    if regression._suite_digest(smoke) != policy.smoke_sha256:
        differences.append("smoke suite requirements changed")
    if set(policy.plans) != {case.technique for case in catalog.cases}:
        differences.append("catalog membership changed")
    if set(policy.field_counts) != {c.id for c in smoke.cases if c.require_fields}:
        differences.append("smoke field requirements changed")

    cases = {}
    digests = {}
    for name, suite in (("smoke", smoke), ("catalog", catalog)):
        digest, rows = regression._read_baseline(root / name / "results.json", suite)
        cases[name] = len(rows)
        digests[name] = digest
        for key, row in rows.items():
            reference = policy.plans.get(row.case.technique)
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
            if row.case.tier == "ingest" and not {"syslog", "receiver", "receipt"}.issubset(
                row.component_sha256
            ):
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
        differences=differences,
        policy_sha256=hashlib.sha256(raw).hexdigest(),
        results_sha256=digests,
        export_sha256=alert["export_sha256"],
        alerts=alert["candidate_checks"],
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path, help="newly generated CI output directory")
    args = cli.parse_args()
    try:
        report = evaluate(args.directory)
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
            reason="check the reviewed policy, both passing suites and complete numeric exports",
        )
    print(json.dumps(report, indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
