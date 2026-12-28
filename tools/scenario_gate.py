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
"""Compare every paired catalog scenario with its reviewed plan and measured joins."""

from __future__ import annotations

import argparse
import json
import sys
from itertools import zip_longest
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.config.settings import Settings
from replicant.core.models import Intensity, ScenarioRunRequest, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario.advisory import build_advisory
from tools.evidence_json import load_evidence
from tools.review_inputs import Once, ReviewInputError, read_reviewed, review_options

POLICY = Path(__file__).with_name("scenario_policy.json")
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Index = Annotated[int, Field(ge=0)]
ScenarioID = Annotated[str, StringConstraints(pattern=r"^SCEN-[0-9]+$")]


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Stage(Strict):
    technique_id: str = Field(pattern=r"^REP-[0-9]+$")
    intensity: Intensity
    positive: int = Field(gt=0)
    negative: int = Field(ge=0)


class Joins(Strict):
    victim: list[Index]
    adversary: list[Index]
    vpn_pivot: list[Index]
    staging_pivot: list[Index]
    credential_pivot: list[Index]
    lateral_path: list[Index]
    lateral_entry: list[Index]
    lateral_handoff: list[Index]


class Chain(Strict):
    plan_sha256: Digest
    plan_sha256_py311: Digest | None = None
    stages: list[Stage] = Field(min_length=1)
    covered_tactics: list[str]
    joins: Joins

    def expected_digest(self) -> str:
        if sys.version_info[:2] == (3, 11) and self.plan_sha256_py311:
            return self.plan_sha256_py311
        return self.plan_sha256


class Policy(Strict):
    version: Literal["replicant-scenario-policy-1"]
    seed: int = Field(ge=1337, le=1337)
    controls: Literal["both"]
    anchor_epoch: int = Field(ge=1752586800, le=1752586800)
    scenarios: dict[ScenarioID, Chain] = Field(min_length=1)


def _compare(reference: Chain, observed: dict[str, Any]) -> list[dict[str, Any]]:
    differences = []
    for name, expected in (
        ("plan_sha256", reference.expected_digest()),
        ("covered_tactics", reference.covered_tactics),
        ("joins", reference.joins.model_dump()),
        ("control_verdict", "complete"),
    ):
        if expected != observed[name]:
            differences.append(dict(field=name, expected=expected, observed=observed[name]))
    for i, (stage, row) in enumerate(zip_longest(reference.stages, observed["stages"])):
        before: dict[str, Any] | None = (
            None
            if stage is None
            else dict(stage.model_dump(), index=i, issues=[], declares_negative=stage.negative > 0)
        )
        if before != row:
            differences.append(dict(field="stage", index=i, expected=before, observed=row))
    return differences


def check(path: Path, *, expected_sha256: str | None = None) -> dict[str, Any]:
    raw, digest = read_reviewed(path, expected_sha256)
    policy = Policy.model_validate(load_evidence(raw))
    catalog = load_catalog(TECHNIQUE_CATALOG)
    scenarios = load_scenario_catalog(SCENARIO_CATALOG, catalog)
    orch = Orchestrator(catalog, Settings())
    results = {}
    differences: list[dict[str, Any]] = []
    for scenario in scenarios.scenarios:
        sid = scenario.id
        request = ScenarioRunRequest(
            scenario_id=sid,
            seed=policy.seed,
            controls=policy.controls,
            anchor_epoch=policy.anchor_epoch,
            no_send=True,
        )
        plan = orch.build_scenario_plan(request, scenarios)
        _, coverage = build_advisory(scenario, plan, catalog)
        row = dict(
            events=len(plan.events),
            plan_sha256=plan_digest(plan.events),
            stages=coverage["stage_controls"],
            control_verdict=coverage["control_verdict"],
            covered_tactics=coverage["covered_tactics"],
            joins={k: coverage[f"{k}_stage_indices"] for k in Joins.model_fields},
        )
        if (plan.scenario_id, plan.seed, plan.controls, plan.anchor_epoch) != (
            sid,
            policy.seed,
            policy.controls,
            policy.anchor_epoch,
        ) or plan.negative_count != sum(s["negative"] for s in row["stages"]):
            differences.append(dict(scenario=sid, field="plan_metadata"))
        results[sid] = row
        if sid in policy.scenarios:
            differences.extend(
                dict(scenario=sid, **d) for d in _compare(policy.scenarios[sid], row)
            )
        else:
            differences.append(dict(scenario=sid, field="added"))
        del plan
    for sid in sorted(policy.scenarios.keys() - results.keys()):
        differences.append(dict(scenario=sid, field="removed"))
    return dict(
        schema="replicant-scenario-gate-1",
        policy_sha256=digest,
        seed=policy.seed,
        controls=policy.controls,
        anchor_epoch=policy.anchor_epoch,
        events=sum(r["events"] for r in results.values()),
        scenarios=results,
        differences=differences,
        verdict="drift" if differences else "match",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--policy", action=Once, type=Path, default=POLICY)
    try:
        args = review_options(cli)
        result = check(args.policy, expected_sha256=args.expect_sha256)
    except ReviewInputError as exc:
        result = dict(verdict="inconclusive", reason=str(exc))
    except (KeyError, OSError, ValueError, OverflowError, NotImplementedError):
        result = dict(verdict="inconclusive", reason="Check the scenario policy and catalog plans.")
    print(json.dumps(dict(result, delivery="not_run", detection="not_run"), indent=2))
    return {"match": 0, "drift": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
