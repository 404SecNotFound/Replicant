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
"""Operator-facing validation and replay commands."""

from __future__ import annotations

from pathlib import Path

from replicant.cli.app import main
from replicant.config.settings import Settings


def test_validate_show_prints_the_resolved_contract(capsys) -> None:
    assert main(["validate", "show", "REP-001"]) == 0
    output = capsys.readouterr().out
    normalized = " ".join(output.split())
    assert "technique_id: REP-001" in output
    assert "expected_event_families" in output
    assert "does not prove collector receipt" in normalized


def test_validate_plan_prints_not_run_and_evidence(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "replicant.cli.app.load_settings",
        lambda: Settings(manifest_dir=str(tmp_path / "manifests")),
    )
    rc = main(
        [
            "validate",
            "REP-011",
            "--tier",
            "plan",
            "--intensity",
            "low",
            "--evidence-dir",
            str(tmp_path / "evidence"),
        ]
    )
    output = capsys.readouterr().out
    assert rc == 0
    assert "PASS" in output
    assert "delivery" in output and "NOT_RUN" in output
    assert "does not prove" in output
    assert (tmp_path / "evidence").is_dir()


def test_validation_usage_and_configuration_errors_exit_three(capsys) -> None:
    assert main(["validate"]) == 3
    assert main(["validate", "REP-999"]) == 3
    assert main(["validate", "REP-001", "--tier", "unknown"]) == 3
    assert "validation" in capsys.readouterr().err.lower()


def test_validation_cli_json_and_usage_codes(tmp_path):
    import json
    import subprocess
    import sys

    base = [sys.executable, "-m", "replicant.cli.app", "validate", "REP-011"]
    for args in [("--vendor", "unknown"), ("--seed", "abc"), ("--tier", "unknown")]:
        assert subprocess.run([*base, *args], cwd=tmp_path, capture_output=True).returncode == 3
    run = subprocess.run([*base, "--json"], cwd=tmp_path, capture_output=True, check=True)
    result = json.loads(run.stdout)
    assert result["technique_id"] == "REP-011"
    assert result["verdict"] == "pass"


def test_live_cli_anchor_defaults_to_now_and_preserves_explicit_history(tmp_path, monkeypatch):
    import json
    import time

    from replicant.core.orchestrator import Orchestrator

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REPLICANT_CONFIG_DIR", str(tmp_path / "config"))
    # Stop at transport dispatch. The real CLI resolves the saved profile and writes
    # preflight and terminal manifests without contacting any collector.
    seen = []

    def fake_emit(self, events, **kwargs):
        seen.append(kwargs["collector"])
        return 0, True

    monkeypatch.setattr(Orchestrator, "_emit", fake_emit)
    assert (
        main(
            [
                "connect",
                "--host",
                "127.0.0.1",
                "--port",
                "6514",
                "--transport",
                "tls",
                "--tls-cafile",
                "./ca.pem",
                "--save",
                "lab-tls",
            ]
        )
        == 0
    )
    for extra, expected in [([], int(time.time())), (["--anchor", "1752586800"], 1752586800)]:
        before = set((tmp_path / "manifests").glob("*.json"))
        assert main(["run", "REP-001", "--profile", "lab-tls", *extra]) == 0
        new = set((tmp_path / "manifests").glob("*.json")) - before
        manifest = json.loads(new.pop().read_text())
        assert abs(manifest["anchor_epoch"] - expected) <= 5
        assert seen[-1].tls_cafile == "./ca.pem"
