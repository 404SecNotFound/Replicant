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
"""The README technique table must not drift from technique-catalog.yaml.

The catalog is the single source of truth, but the README table is what a
reader actually scans, and the two have drifted before (stale ATT&CK ids).
Technique names and log-type wording may differ editorially, so only the
stable identifiers are asserted: REP id, UC id, and the ATT&CK technique set.
"""

from __future__ import annotations

import re
from pathlib import Path

from replicant.core.models import load_catalog

ROOT = Path(__file__).resolve().parents[1]
CATALOG = load_catalog(ROOT / "replicant" / "data" / "technique-catalog.yaml")

_ROW = re.compile(r"^\|\s*(REP-\d+)\s*\|")


def _readme_rows() -> dict[str, tuple[str, frozenset[str]]]:
    """REP id -> (UC id, ATT&CK technique set) parsed from the README table."""
    rows: dict[str, tuple[str, frozenset[str]]] = {}
    for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines():
        if not _ROW.match(line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rep_id, _, _, uc_id, attack = cells[0], cells[1], cells[2], cells[3], cells[4]
        techniques = frozenset(t.strip() for t in attack.split(",") if t.strip())
        rows[rep_id] = (uc_id, techniques)
    return rows


def test_readme_table_covers_every_catalog_entry() -> None:
    rows = _readme_rows()
    catalog_ids = {technique.id for technique in CATALOG.techniques}
    assert set(rows) == catalog_ids
    assert len(rows) == 31


def test_readme_rows_match_catalog_uc_and_attack_ids() -> None:
    rows = _readme_rows()
    for technique in CATALOG.techniques:
        uc_id, attack = rows[technique.id]
        assert uc_id == technique.ndr_uc, f"{technique.id} UC id drifted"
        assert attack == frozenset(technique.attack.techniques), (
            f"{technique.id} ATT&CK drifted: README {sorted(attack)} vs "
            f"catalog {sorted(technique.attack.techniques)}"
        )


def test_current_operating_guides_follow_the_catalog() -> None:
    from replicant.core.models import SCENARIO_CATALOG_PATH, load_scenario_catalog
    from replicant.validation.contract import load_contracts

    scenarios = load_scenario_catalog(SCENARIO_CATALOG_PATH, CATALOG)
    uat = (ROOT / "tasks/uat-plan.md").read_text()
    ids = [scenario.id for scenario in scenarios.scenarios]
    for case in ("TUI-07", "CHAIN-01"):
        row = next(line for line in uat.splitlines() if line.startswith(f"| {case} |"))
        assert re.findall(r"SCEN-\d+", row) == ids
    contracts = load_contracts(CATALOG).contracts
    standalone = sum(c.negative_control.mode == "standalone" for c in contracts)
    guide = (ROOT / "docs/offline-detection-validation.md").read_text()
    assert f"{len(contracts)} techniques, including {standalone} standalone controls" in guide
    assert "web-evidence/" in guide
    for path in ("tasks/lab-test-runbook.md", "docs/detection-specs/REP-001.md"):
        commands = [
            line
            for line in (ROOT / path).read_text().splitlines()
            if line.startswith("replicant run REP-001 ") and "--controls" in line
        ]
        for control in ("positive", "negative"):
            assert any(
                f"--controls {control}" in line
                and "--duration 15m" in line
                and "--speed" not in line
                and "--pace plan" in line
                for line in commands
            )


def test_readme_offline_commands_work(tmp_path, monkeypatch, capsys):
    import json
    import shlex

    from replicant.cli.app import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REPLICANT_CONFIG_DIR", str(tmp_path / "config"))
    readme = (ROOT / "README.md").read_text()
    block = readme.split("Start offline.", 1)[1].split("```bash", 1)[1].split("```", 1)[0]
    lines = block.strip().splitlines()
    assert len(lines) == 3
    for line in lines:
        program, *args = shlex.split(line)
        assert program == "replicant"
        assert args[0] in {"list", "validate"} or (args[0] == "run" and "--no-send" in args)
        assert main(args) == 0
        output = capsys.readouterr().out
    assert (tmp_path / "rep001.log").is_file()
    assert json.loads(output)["verdict"] == "pass"


def test_node_engine_boundaries_match_installer():
    import subprocess

    script = (ROOT / "scripts/install.sh").read_text()
    # Exercise the pure version checks without running any installer action.
    checks = "\n".join(
        re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}", script).group()
        for name in ("version_is_prerelease", "node_version_supported")
    )
    for version, expected in {
        "18.20.8": False,
        "20.18.99": False,
        "20.19.0": True,
        "20.19.0~rc1": False,
        "21.9.0": False,
        "22.11.99": False,
        "22.12.0": True,
        "1:22.12.0+dfsg-1": True,
        "24.0.0": True,
    }.items():
        result = subprocess.run(
            ["bash", "-c", checks + '\nnode_version_supported "$1"', "test", version]
        )
        assert (result.returncode == 0) is expected, version
