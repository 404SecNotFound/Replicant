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
"""Even self-consistently hashed files can disagree about what a run measured."""

import hashlib
import json
import time
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import snapshot


def run(tmp_path, tier="plan", drop=False, transport="tcp"):
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(manifest_dir=str(tmp_path)))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", seed=7),
        tier=tier,
        ingest_transport=transport,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def rewrite(pack, name, **changes):
    path = pack / name
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **changes}))
    recipe = pack / "replay.json"
    data = json.loads(recipe.read_bytes())
    data["artifact_sha256"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
    recipe.write_text(json.dumps(data))


def read(pack):
    return snapshot(pack.parent, "fortigate", int(time.time()), 30)


def test_replay_version_warning_keeps_run_as_stale_history(tmp_path):
    pack = run(tmp_path)
    rewrite(pack, "manifest.json", replicant_version="previous")
    recipe = pack / "replay.json"
    recipe.write_text(
        json.dumps({**json.loads(recipe.read_bytes()), "replicant_version": "previous"})
    )
    (row,) = read(pack)["runs"]
    assert row["stale"] == ["version"]
    assert row["generated"] == "pass"


@pytest.mark.parametrize(
    "change",
    [
        "claim-receipt",
        "claim-detection",
        "wrong-verdict",
        "wrong-count",
        "missing-checks",
        "failed-check",
        "duplicated-check",
        "unmeasured-plan",
        "incomplete-manifest",
        "manifest-error",
        "reversed-clock",
        "naive-clock",
    ],
)
def test_contradictions_exclude_the_pack_even_after_rehash(tmp_path, change):
    pack = run(tmp_path)
    result = json.loads((pack / "result.json").read_bytes())
    checks = result["checks"]
    if change == "claim-receipt":
        result["tier"] = "ingest"
        result["dimensions"]["delivery"] = "pass"
    elif change == "claim-detection":
        result["dimensions"]["detection"] = "pass"
    elif change == "wrong-verdict":
        result["verdict"] = "fail_contract"
    elif change == "wrong-count":
        result["observed_events"] -= 1
    elif change == "missing-checks":
        checks.clear()
    elif change == "failed-check":
        checks[-1]["status"] = "fail"
    elif change == "duplicated-check":
        checks.append(checks[0])
    elif change == "unmeasured-plan":
        checks[0]["status"] = "not_run"
    elif change == "incomplete-manifest":
        rewrite(pack, "manifest.json", planned_event_count=3)
    elif change == "manifest-error":
        rewrite(pack, "manifest.json", error="interrupted")
    elif change == "reversed-clock":
        rewrite(pack, "manifest.json", started_at="2099-01-01T00:00:00+00:00")
    elif change == "naive-clock":
        rewrite(pack, "manifest.json", started_at="2025-01-01T00:00:00")
    rewrite(pack, "result.json", **result)
    data = read(pack)
    assert data["invalid"] == [pack.name] and not data["runs"]


@pytest.mark.parametrize("transport", ["udp", "tcp"])
@pytest.mark.parametrize("drop", [True, False])
def test_loopback_failure_remains_visible_and_cannot_be_promoted(tmp_path, transport, drop):
    pack = run(tmp_path, "ingest", drop, transport)
    (row,) = read(pack)["runs"]
    assert row["received"] == ("fail_no_events" if drop else "pass")
    assert row["generated"] == "pass" and not row["stale"]
    result = json.loads((pack / "result.json").read_bytes())
    if drop:
        result["verdict"] = result["dimensions"]["delivery"] = "pass"
        result["observed_events"] = result["expected_events"]
    elif transport == "tcp":
        result["checks"] = [c for c in result["checks"] if c["id"] != "ingest-payloads"]
    else:
        rewrite(pack, "manifest.json", target="dry-run", transport="none", send_stats=None)
    rewrite(pack, "result.json", **result)
    data = read(pack)
    assert data["invalid"] == [pack.name] and not data["runs"]
