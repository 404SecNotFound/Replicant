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
"""Recheck completed plan measurements against the full replay, including sampled packs."""

from __future__ import annotations

from replicant.core.models import RunManifest
from replicant.core.orchestrator import Orchestrator
from replicant.scenario.engine import ScenarioPlan
from replicant.validation.evaluator import evaluate_plan
from replicant.validation.verdict import ValidationResult, Verdict


class MissingPlanChecks(ValueError):
    """Keep the missing measurement names available for a release review."""

    def __init__(self, missing: set[str]) -> None:
        super().__init__("missing plan measurements")
        self.missing = missing


def verify_plan(
    orchestrator: Orchestrator,
    plan: ScenarioPlan,
    manifest: RunManifest,
    result: ValidationResult,
) -> Verdict:
    """Compare decision inputs, independent of presentation text and receipt outcomes."""
    positives = sum(event.control == "positive" for event in plan.events)
    counts = {"positive": positives, "negative": len(plan.events) - positives}
    if manifest.planned_control_counts != counts or manifest.emitted_control_counts != counts:
        raise ValueError("control counts disagree with replay")

    expected = evaluate_plan(
        orchestrator.validation_contract(manifest.technique_id),
        plan,
        seed=manifest.seed,
        run_id=manifest.run_id,
        entities=orchestrator.entities,
    )
    checks = [c for c in result.checks if not c.id.startswith("ingest-")]
    actual = {c.id: c.status for c in checks}
    required = {c.id: c.status for c in expected.checks}
    if missing := required.keys() - actual.keys():
        raise MissingPlanChecks(missing)
    if len(actual) != len(checks) or actual != required:
        raise ValueError("plan measurements disagree with replay")
    for key, status in expected.dimensions.items():
        if key != "delivery" and result.dimensions.get(key) != status:
            raise ValueError("plan dimensions disagree with replay")
    return expected.verdict
