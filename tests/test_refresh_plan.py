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
"""Exercise targeted refresh suggestions with real validation packs."""

import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import file_digest
from replicant.resources import TECHNIQUE_CATALOG
from tools.coverage_snapshot import snapshot

CATALOG = load_catalog(TECHNIQUE_CATALOG)


def generate(root, seed=1337, vendor="fortigate", transport=None, drop=False, **options):
    orch = Orchestrator(CATALOG, Settings(vendor=vendor, manifest_dir=str(root / "logs")))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", no_send=True, seed=seed, **options),
        tier="ingest" if transport else "plan",
        ingest_transport=transport or "udp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def change(pack, **updates):
    path = pack / "replay.json"
    recipe = json.loads(path.read_bytes())
    recipe.update(updates)
    path.write_text(json.dumps(recipe))


def run(root, monkeypatch, capsys, now, days=30, warn=None):
    from tools import refresh_plan

    monkeypatch.setattr(time, "time", lambda: now)
    argv = ["refresh_plan", str(root), "--max-days", str(days)]
    if warn is not None:
        argv.extend(["--warn-days", str(warn)])
    monkeypatch.setattr(sys, "argv", argv)
    capsys.readouterr()
    code = refresh_plan.main()
    io = capsys.readouterr()
    assert not io.err and "private-value" not in io.out
    data = json.loads(io.out)
    assert data["detection"] == "not_run"
    return code, data


def test_exact_age_and_duplicate_cases(tmp_path, monkeypatch, capsys):
    paths = [generate(tmp_path), generate(tmp_path)]
    generate(tmp_path, vendor="checkpoint")
    other = generate(tmp_path, seed=7)
    now = int(time.time())
    records = snapshot(tmp_path, "fortigate", now, 1)["runs"]
    assert all("transport" not in row for row in records)
    oldest = min(r["ended"] for r in records)
    assert run(tmp_path, monkeypatch, capsys, oldest + 86400, 1)[0] == 0
    hashes = {p: file_digest(p) for p in tmp_path.glob("RUN-*/*")}
    monkeypatch.setattr(Orchestrator, "validate", lambda *a, **k: pytest.fail("executed advice"))
    code, data = run(tmp_path, monkeypatch, capsys, now + 86401, 1)
    assert code == 1 and len(data["refresh"]) == 2 and not data["current"]
    first, second = data["refresh"]
    assert first["history"][0]["run"] == other.name
    assert {r["run"] for r in second["history"]} == {p.name for p in paths}
    assert all(r["stale"] == ["age"] for r in second["history"])
    assert second["argv"] == [
        "replicant",
        "validate",
        "REP-011",
        "--vendor",
        "fortigate",
        "--intensity",
        "low",
        "--seed",
        "1337",
        "--tier",
        "plan",
    ]
    assert hashes == {p: file_digest(p) for p in hashes}


def test_refresh_preserves_loopback_transport_and_shows_drift(tmp_path, monkeypatch, capsys):
    generate(tmp_path)
    for transport in ("udp", "tcp"):
        pack = generate(tmp_path, transport=transport)
        components = json.loads((pack / "replay.json").read_bytes())["component_sha256"]
        del components["receipt"]
        change(pack, component_sha256=components)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 1 and len(data["current"]) == 1
    assert len(data["refresh"]) == 2
    for item, transport in zip(data["refresh"], ("tcp", "udp"), strict=True):
        assert item["argv"][-4:] == ["--tier", "ingest", "--transport", transport]
        assert item["history"][0]["components"] == ["receipt"]
        assert item["history"][0]["stale"] == ["components"]


def test_replacement_keeps_stale_history_without_repeating_work(tmp_path, monkeypatch, capsys):
    # Make the replacement strictly newer even on fast filesystems.
    with monkeypatch.context() as clock:
        previous = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        clock.setattr("replicant.core.orchestrator.now_dubai_iso", lambda: previous)
        stale = generate(tmp_path)
    (stale / "telemetry.cef").write_text("private-value")
    current = generate(tmp_path)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 0 and not data["refresh"]
    (item,) = data["current"]
    assert item["run"] == current.name and "argv" not in item
    assert item["history"][0]["artifacts"] == ["telemetry.cef"]


def test_current_failure_needs_investigation_even_with_an_old_pass(tmp_path, monkeypatch, capsys):
    generate(tmp_path, transport="tcp")
    bad = generate(tmp_path, transport="tcp", drop=True)
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()))
    assert code == 1 and not data["current"] and not data["refresh"]
    (item,) = data["investigate"]
    assert item["run"] == bad.name and item["received"] == "fail_no_events"
    assert "argv" not in item


@pytest.mark.parametrize("case", ["override", "anchor", "future", "manifest", "legacy", "result"])
def test_never_generate_a_command_for_ambiguous_requests(tmp_path, monkeypatch, capsys, case):
    kwargs = {}
    if case == "override":
        kwargs["param_overrides"] = {"logins": 2}
    if case == "anchor":
        kwargs["anchor_epoch"] = 1752586900
    pack = generate(tmp_path, **kwargs)
    if case in ("manifest", "result"):
        path = pack / (case + ".json")
        path.write_bytes(path.read_bytes() + b" ")
    elif case == "legacy":
        path = pack / "replay.json"
        recipe = json.loads(path.read_bytes())
        del recipe["component_sha256"], recipe["artifact_sha256"]
        recipe["schema_version"] = "1.0"
        path.write_text(json.dumps(recipe))
    offset = -60 if case == "future" else 31 * 86400
    code, data = run(tmp_path, monkeypatch, capsys, int(time.time()) + offset)
    assert code == 1 and not data["refresh"]
    (item,) = data["review"]
    assert item["run"] == pack.name and item["reason"] and "argv" not in item


def test_empty_invalid_and_unreadable_are_distinct(tmp_path, monkeypatch, capsys):
    now = int(time.time())
    assert run(tmp_path, monkeypatch, capsys, now)[0] == 2
    assert run(tmp_path / "private-value", monkeypatch, capsys, now)[0] == 2
    assert run(tmp_path, monkeypatch, capsys, now, 0)[0] == 2
    pack = generate(tmp_path)
    (pack / "replay.json").write_text('{"seed": 1, "seed": 2}')
    code, data = run(tmp_path, monkeypatch, capsys, now)
    assert code == 1 and data["invalid"] == [pack.name] and not data["refresh"]


def capture_at(root, monkeypatch, second, **options):
    with monkeypatch.context() as ctx:
        ctx.setattr(
            "replicant.core.orchestrator.now_dubai_iso",
            lambda: datetime.fromtimestamp(second, UTC).isoformat(),
        )
        return generate(root, **options)


def test_deadline_boundaries_match_the_scorecard(tmp_path, monkeypatch, capsys):
    from tests.test_scorecard import check

    end = 1800000000
    pack = capture_at(tmp_path, monkeypatch, end, transport="tcp")
    expiry = end + 2 * 86400 + 1
    hashes = {p: file_digest(p) for p in pack.iterdir() if p.is_file()}
    monkeypatch.setattr(Orchestrator, "validate", lambda *a, **kw: pytest.fail("ran advice"))
    for age, warning, group in [
        (86400, 1, "current"),
        (86401, 1, "expiring"),
        (172800, 1, "expiring"),
        (172800, 0, "current"),
        (172801, 1, "refresh"),
    ]:
        now = end + age
        code, data = run(tmp_path, monkeypatch, capsys, now, days=2, warn=warning)
        assert code == (0 if group == "current" else 1)
        assert data["schema"] == "replicant-refresh-2" and data["warn_days"] == warning
        score = check(
            tmp_path,
            monkeypatch,
            capsys,
            "--technique",
            "REP-011",
            "--max-days",
            "2",
            "--warn-days",
            str(warning),
            code=code,
            now=now,
        )
        assert score["next_expiry"] == data["next_expiry"]
        assert sum(len(data[k]) for k in ("current", "expiring", "refresh")) == 1
        [item] = data[group]
        if group == "refresh":
            assert data["next_expiry"] is None and "expires_at" not in item
            assert item["history"][0]["stale"] == ["age"]
        else:
            assert data["next_expiry"] == item["expires_at"] == expiry
            assert item["run"] == pack.name and item["received"] == "pass"
        if group == "current":
            assert "argv" not in item
        else:
            assert item["argv"][-4:] == ["--tier", "ingest", "--transport", "tcp"]
    assert hashes == {p: file_digest(p) for p in hashes}


def test_only_latest_pass_of_each_kind_can_expire(tmp_path, monkeypatch, capsys):
    now = 1800000000
    capture_at(tmp_path, monkeypatch, now - 120, transport="tcp")
    renewal = capture_at(tmp_path, monkeypatch, now, transport="tcp")
    plan = capture_at(tmp_path, monkeypatch, now - 40)
    udp = capture_at(tmp_path, monkeypatch, now - 20, transport="udp")
    code, result = run(tmp_path, monkeypatch, capsys, now, days=2, warn=2)
    assert code == 1 and not result["refresh"]
    assert [i["run"] for i in result["current"]] == [renewal.name]
    first, second = result["expiring"]
    assert first["run"] == plan.name and first["argv"][-2:] == ["--tier", "plan"]
    assert second["run"] == udp.name and second["argv"][-2:] == ["--transport", "udp"]
    assert result["next_expiry"] == first["expires_at"] < second["expires_at"]


def test_failures_and_uncertain_requests_do_not_get_renewal_commands(tmp_path, monkeypatch, capsys):
    now = 1800000000
    for drop in (True, False):
        capture_at(tmp_path, monkeypatch, now - 30, transport="tcp", drop=drop)
    capture_at(tmp_path, monkeypatch, now - 40)
    stale = capture_at(tmp_path, monkeypatch, now - 20)
    (stale / "telemetry.cef").write_text("private-value")
    capture_at(tmp_path, monkeypatch, now + 1, seed=3)
    capture_at(tmp_path, monkeypatch, now - 50, seed=4, param_overrides={"logins": 2})
    code, result = run(tmp_path, monkeypatch, capsys, now, days=1, warn=2)
    assert code == 1 and not result["current"] and not result["expiring"]
    [failure] = result["investigate"]
    assert failure["received"] == "fail_no_events" and "argv" not in failure
    assert failure["expires_at"] == result["next_expiry"] == now - 30 + 86401
    assert result["refresh"][0]["history"][0]["run"] == stale.name
    assert len(result["review"]) == 2 and all("argv" not in i for i in result["review"])


def test_deadlines_are_opt_in_and_negative_warning_is_invalid(tmp_path, monkeypatch, capsys):
    now = 1800000000
    capture_at(tmp_path, monkeypatch, now - 5)
    code, data = run(tmp_path, monkeypatch, capsys, now)
    assert code == 0 and data["schema"] == "replicant-refresh-1"
    assert not {"expiring", "warn_days", "next_expiry"} & data.keys()
    assert "expires_at" not in data["current"][0]
    assert run(tmp_path, monkeypatch, capsys, now, warn=-1)[0] == 2


def export_suite(root, monkeypatch, capsys, target, *flags, code=1):
    from tools import refresh_plan

    monkeypatch.setattr(
        sys, "argv", ["refresh_plan", str(root), "--write-suite", str(target), *map(str, flags)]
    )
    capsys.readouterr()
    assert refresh_plan.main() == code
    result = json.loads(capsys.readouterr().out)
    assert "private-value" not in str(result)
    return result


def test_refresh_suite_preserves_loopback_transport_and_baseline(tmp_path, monkeypatch, capsys):
    import yaml

    from tools import regression

    root = tmp_path / "packs"
    now = int(time.time())
    for transport in ("tcp", "udp", None, None):
        capture_at(root, monkeypatch, now - 32 * 86400, transport=transport)
    capture_at(root, monkeypatch, now - 29 * 86400, seed=9)
    capture_at(root, monkeypatch, now, seed=10)
    capture_at(root, monkeypatch, now, transport="tcp", seed=11, drop=True)
    capture_at(root, monkeypatch, now, seed=12, param_overrides={"logins": 2})
    path = tmp_path / "refresh.yaml"
    with monkeypatch.context() as ctx:
        ctx.setattr(Orchestrator, "validate", lambda *a, **kw: pytest.fail("ran advice"))
        report = export_suite(root, ctx, capsys, path, "--warn-days", 2)
    assert report["suite"] == dict(status="written", cases=4, remaining=0)
    assert len(report["investigate"]) == len(report["review"]) == len(report["current"]) == 1
    suite = regression.Suite.model_validate(yaml.safe_load(path.read_bytes()))
    out = tmp_path / "rerun"
    assert regression.run(suite, out) == 0
    results = json.loads((out / "results.json").read_bytes())["results"]
    assert [
        (
            r["case"]["seed"],
            json.loads((out / r["evidence"] / "manifest.json").read_bytes())["transport"],
        )
        for r in results
    ] == [(1337, "tcp"), (1337, "udp"), (1337, "none"), (9, "none")]
    suite.cases[1].transport = "tcp"
    with pytest.raises(ValueError, match="transport"):
        regression.run(suite, tmp_path / "different", out / "results.json")


def test_suite_protects_packs_and_withholds_ambiguous_inventory(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    path = tmp_path / "suite.yaml"
    assert export_suite(tmp_path, monkeypatch, capsys, path, code=0)["suite"]["status"] == "empty"
    assert not path.exists()
    for opts in [("--limit", 0), ("--max-days", 1, "--max-days", 2), ("--write-suite", path)]:
        export_suite(tmp_path, monkeypatch, capsys, path, "--warn-days", 31, *opts, code=2)
        assert not path.exists()
    export_suite(
        tmp_path, monkeypatch, capsys, pack / "private-value.yaml", "--warn-days", 31, code=2
    )
    assert not (pack / "private-value.yaml").exists()
    path.write_text("original")
    export_suite(tmp_path, monkeypatch, capsys, path, "--warn-days", 31, code=2)
    assert path.read_text() == "original"
    (pack / "replay.json").write_text("{}")
    generate(tmp_path, seed=9)
    new = tmp_path / "new.yaml"
    assert (
        export_suite(tmp_path, monkeypatch, capsys, new, "--warn-days", 31)["suite"]["status"]
        == "withheld"
    )
    assert not new.exists()


def test_suite_limits_prioritize_stale_over_expiring(tmp_path, monkeypatch, capsys):
    import yaml

    now = int(time.time())
    for seed, days in [(1, 28), (2, 29), (3, 31)]:
        capture_at(tmp_path, monkeypatch, now - days * 86400, seed=seed)
    path = tmp_path / "plan.yaml"
    report = export_suite(tmp_path, monkeypatch, capsys, path, "--warn-days", 3, "--limit", 2)
    assert report["suite"] == dict(status="written", cases=2, remaining=1)
    assert [c["seed"] for c in yaml.safe_load(path.read_bytes())["cases"]] == [3, 2]
