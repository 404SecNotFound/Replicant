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
"""Local evidence and exports keep each vendor's measurements separate."""

from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import RunRequest
from replicant.core.orchestrator import Orchestrator
from tests.test_attack_gaps import CATALOG
from tests.test_scorecard import check, ended
from tools.regression import Suite, run

SCOPE = ["--vendor", "all", "--technique", "REP-011"]


def pack(root, vendor, transport=None, drop=False):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, manifest_dir=str(root / "logs")))
    result = orch.validate(
        RunRequest(technique_id="REP-011", seed=1337, intensity="low", no_send=True),
        tier="ingest" if transport else "plan",
        ingest_transport=transport or "tcp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def test_matrix_exports_only_missing_steps_and_rechecks_actual_receipts(
    tmp_path, monkeypatch, capsys
):
    first = tmp_path / "first"
    second = tmp_path / "second"
    ok = pack(first, "fortigate", "udp")
    plan = pack(second, "paloalto")
    target = tmp_path / "private-value.yaml"
    args = [*SCOPE, "--transport", "udp", "--also-from", str(second)]
    data = check(first, monkeypatch, capsys, *args, "--write-suite", str(target))
    assert data["local_detection"] == "not_run"
    assert data["totals"] == {"current": 1, "missing_plan": 1, "missing_receipt": 1}
    assert data["latest"] == {
        "REP-011": {
            "fortigate": "current",
            "paloalto": "missing_receipt",
            "checkpoint": "missing_plan",
        }
    }
    assert data["profiles"]["fortigate"]["entries"][0]["receipt"]["run"] == ok.name
    assert data["profiles"]["paloalto"]["entries"][0]["plan"]["run"] == plan.name
    assert data["suite"] == dict(status="written", cases=2, remaining=0)
    suite = Suite.model_validate(yaml.safe_load(target.read_text()))
    assert [(c.id, c.tier, c.transport) for c in suite.cases] == [
        ("REP-011-checkpoint", "plan", None),
        ("REP-011-paloalto", "ingest", "udp"),
    ]
    extra = tmp_path / "next"
    assert run(suite, extra) == 0
    updated = check(first, monkeypatch, capsys, *args, "--also-from", str(extra / "evidence"))
    assert updated["totals"] == {"current": 2, "missing_receipt": 1}
    assert updated["latest"]["REP-011"]["checkpoint"] == "missing_receipt"


def test_matrix_has_one_clock_and_preserves_each_history_decision(tmp_path, monkeypatch, capsys):
    packs = [pack(tmp_path, v, "tcp") for v in VENDORS]
    now = max(ended(p) for p in packs) + 5
    result = check(tmp_path, monkeypatch, capsys, *SCOPE, code=0, now=now)
    assert result["totals"] == {"current": 3} and "suite" not in result
    assert result["next_expiry"] == min(ended(p) for p in packs) + 30 * 86400 + 1
    out = tmp_path / "suite.yaml"
    args = ["--history-days", "1", "--max-gap-seconds", "1"]
    history = check(
        tmp_path, monkeypatch, capsys, *SCOPE, *args, "--write-suite", str(out), now=now
    )
    assert history["latest"] == result["latest"]
    assert history["verdict"] == "action_required" and history["suite"]["status"] == "empty"
    assert not out.exists()
    for vendor in VENDORS:
        individual = check(
            tmp_path,
            monkeypatch,
            capsys,
            "--vendor",
            vendor,
            "--technique",
            "REP-011",
            *args,
            now=now,
        )
        assert history["profiles"][vendor] == individual
        assert individual["as_of"] == history["as_of"] == now


def test_matrix_one_batch_limit_across_vendors(tmp_path, monkeypatch, capsys):
    out = tmp_path / "batch.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        "--vendor",
        "all",
        "--intensity",
        "medium",
        "--seed",
        "42",
        "--limit",
        "4",
        "--write-suite",
        str(out),
    )
    n = len(CATALOG.techniques) * len(VENDORS)
    assert data["totals"] == {"missing_plan": n}
    assert data["suite"] == dict(status="written", cases=4, remaining=n - 4)
    suite = Suite.model_validate(yaml.safe_load(out.read_text()))
    ids = sorted(t.id for t in CATALOG.techniques)
    assert [c.id for c in suite.cases] == [f"{i}-{v}" for i in ids for v in VENDORS][:4]
    assert all(c.seed == 42 and c.intensity == "medium" for c in suite.cases)


def test_matrix_never_retries_stale_or_failed_profiles(tmp_path, monkeypatch, capsys):
    pack(tmp_path, "fortigate", "tcp", drop=True)
    stale = pack(tmp_path, "paloalto", "tcp")
    (stale / "REPORT.md").write_text("private-value")
    current = pack(tmp_path, "checkpoint", "tcp")
    target = tmp_path / "next.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        *SCOPE,
        "--write-suite",
        str(target),
        "--warn-days",
        "7",
        now=ended(current) + 25 * 86400,
    )
    assert data["totals"] == {"failed": 1, "stale": 1, "expiring": 1}
    [case] = Suite.model_validate(yaml.safe_load(target.read_text())).cases
    assert (case.id, case.tier, case.transport) == ("REP-011-checkpoint", "ingest", "tcp")


@pytest.mark.parametrize("problem", ["bad_pack", "future_history"])
def test_matrix_withholds_entire_export_for_incomplete_review(
    tmp_path, monkeypatch, capsys, problem
):
    bad = pack(tmp_path, "checkpoint")
    now = ended(bad)
    if problem == "bad_pack":
        (bad / "result.json").write_text("{}")
    else:
        now -= 1
    path = tmp_path / "next.yaml"
    data = check(
        tmp_path,
        monkeypatch,
        capsys,
        *SCOPE,
        "--write-suite",
        str(path),
        "--history-days",
        "1",
        code=2,
        now=now,
    )
    assert data["verdict"] == "inconclusive"
    assert data["suite"] == dict(status="withheld", cases=0) and not path.exists()
    assert "latest" not in data and "totals" not in data


@pytest.mark.parametrize(
    "extra",
    [
        ["--pilot", "private-value", "--current-scope", "private-value"],
        ["--vendor", "fortigate"],
        ["--limit", "0"],
        ["--limit", "501"],
        ["--seed", "-1"],
    ],
)
def test_matrix_rejects_invalid_scope_before_output(tmp_path, monkeypatch, capsys, extra):
    target = tmp_path / "review.yaml"
    result = check(
        tmp_path,
        monkeypatch,
        capsys,
        "--vendor",
        "all",
        *extra,
        "--write-suite",
        str(target),
        code=2,
    )
    assert "profiles" not in result and not target.exists()
