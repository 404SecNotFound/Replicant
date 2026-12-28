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
"""Compare fresh low-preset signal values and mapping coverage with reviewed expectations."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from tools.evidence_json import load_evidence
from tools.review_inputs import Once, ReviewInputError, read_reviewed, review_options
from tools.value_review import review_preset

POLICY = Path(__file__).with_name("signal_policy.json")
Signal = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]+:[A-Za-z0-9_-]+/[A-Za-z0-9_]+$")]
Technique = Annotated[str, StringConstraints(pattern=r"^REP-[0-9]+$")]
Key = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_]+$")]
Count = Annotated[int, Field(ge=0)]


class Expectation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    native: dict[str, Key | None]
    planned: dict[Technique, Count] = Field(min_length=1)


class Policy(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    version: Literal["replicant-signal-policy-1"]
    seed: int = Field(ge=1337, le=1337)
    intensity: Literal["low"]
    controls: Literal["both"]
    signals: dict[Signal, Expectation] = Field(min_length=1)


def check(path: Path, *, expected_sha256: str | None = None) -> dict[str, Any]:
    raw, digest = read_reviewed(path, expected_sha256)
    policy = Policy.model_validate(load_evidence(raw))
    if any(set(s.native) != set(VENDORS) for s in policy.signals.values()):
        raise ValueError("each field needs an explicit decision for every profile")
    expected = {
        (technique, vendor, field): (native, planned)
        for field, signal in policy.signals.items()
        for technique, planned in signal.planned.items()
        for vendor, native in signal.native.items()
    }
    catalog = load_catalog(TECHNIQUE_CATALOG)
    fields = Counter(matched=0, unmapped=0, not_applicable=0, failed=0)
    events = matched_values = 0
    differences: list[dict[str, Any]] = []
    blocked = []
    for technique in catalog.techniques:
        result = review_preset(
            catalog, technique.id, seed=policy.seed, intensity=policy.intensity, require_all=False
        )
        for vendor in VENDORS:
            profile = result["profiles"][vendor]
            events += result["events"]
            if profile["verdict"] != "pass":
                blocked.append(dict(technique=technique.id, profile=vendor))
            for field, row in profile["fields"].items():
                case = dict(technique=technique.id, profile=vendor, field=field)
                fields[row["status"]] += 1
                matched_values += row["matched"]
                prior = expected.pop((technique.id, vendor, field), None)
                if prior is None:
                    differences.append(dict(case, kind="added"))
                else:
                    native, planned = prior
                    if native != row["native"]:
                        differences.append(
                            dict(case, kind="mapping", before=native, after=row["native"])
                        )
                    if planned != row["planned"]:
                        differences.append(
                            dict(case, kind="planned", before=planned, after=row["planned"])
                        )
                if row["native"] is not None and row["matched"] != row["planned"]:
                    differences.append(
                        dict(
                            case,
                            kind="value",
                            first_fault_line=row["first_fault_line"],
                            faults=row["faults"],
                            planned=row["planned"],
                            matched=row["matched"],
                        )
                    )
    for technique_id, vendor, field in sorted(expected):
        differences.append(
            dict(technique=technique_id, profile=vendor, field=field, kind="removed")
        )
    return dict(
        schema="replicant-signal-gate-1",
        scope="Local synthetic catalog values and native mappings only",
        policy_sha256=digest,
        seed=policy.seed,
        intensity=policy.intensity,
        controls=policy.controls,
        events=events,
        fields=fields,
        matched_values=matched_values,
        differences=differences,
        blocked_profiles=blocked,
        verdict="drift" if differences or blocked else "match",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--policy", action=Once, type=Path, default=POLICY)
    try:
        args = review_options(cli)
        result = check(args.policy, expected_sha256=args.expect_sha256)
    except ReviewInputError as exc:
        result = dict(verdict="inconclusive", reason=str(exc))
    except (KeyError, OSError, ValueError, OverflowError):
        result = dict(verdict="inconclusive", reason="Check the policy, plan and CEF rendering.")
    print(json.dumps(dict(result, delivery="not_run", detection="not_run"), indent=2))
    return {"match": 0, "drift": 1, "inconclusive": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
