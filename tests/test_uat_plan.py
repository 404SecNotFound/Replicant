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
"""Check active acceptance criteria against CI, leaving dated results alone."""

import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PLAN = (ROOT / "tasks/uat-plan.md").read_text()
JOBS = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
INSTALLER = (ROOT / "scripts/install.sh").read_text()


def row(case):
    (line,) = [line for line in PLAN.splitlines() if line.startswith(f"| {case} | ")]
    return line


def test_acceptance_commands_match_ci():
    def command(job, name):
        (step,) = [s for s in JOBS[job]["steps"] if s.get("name") == name]
        run = step["run"]
        return f"(cd {step['working-directory']} && {run})" if "working-directory" in step else run

    for case, job, names in [
        ("CORE-10", "python", ["pytest"]),
        ("CORE-10", "frontend", ["vitest"]),
        ("CORE-11", "python", ["black", "ruff", "mypy"]),
        ("WEB-00", "frontend", ["Build", "Assert the build actually produced a page"]),
    ]:
        for name in names:
            assert f"`{command(job, name)}`" in row(case)


def test_acceptance_gates_use_the_current_run():
    round_three = (
        PLAN.split("## 14. Exit criteria")[1].split("### Round 3")[1].split("### Round 4")[0]
    )
    for section in (row("QG-1"), round_three):
        assert not re.search(r"\b\d+ (?:Python|frontend|tests)\b", section, re.I)
    assert "SIEM-08" in round_three and "SIEM-09" in round_three


def test_installer_cases_match_ci():
    section = PLAN.split("## 10. Suite G")[1].split("## 11. Suite H")[0]
    cases = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \| (\d+) \| (yes|no) \|$", section, re.M)
    expected = {
        (
            c["image"],
            c["flags"],
            str(c["expect_exit"]),
            "yes" if c.get("expect_no_mutation") else "no",
        )
        for c in JOBS["installer"]["strategy"]["matrix"]["include"]
    }
    assert set(cases) == expected and len(cases) == len(expected)
    requirement = re.search(r'^readonly NODE_REQUIREMENT="(.*)"$', INSTALLER, re.M)
    assert requirement and requirement[1] in row("IN-4")


def test_installer_verification_requires_a_temp_file(tmp_path):
    # Exercise just the two helpers. A shell function shadows mktemp in this process.
    helpers = "\n".join(
        re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}", INSTALLER).group()
        for name in ("new_tmp_file", "verify_cmd")
    )
    result = subprocess.run(
        [
            "bash",
            "-c",
            """set -eu
REPO_ROOT="$PWD"
mktemp() { return 1; }
warn() { echo "$1"; }
""" + helpers + "\nverify_cmd sample touch ran",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert "could not be verified" in result.stdout
    assert not (tmp_path / "ran").exists()
    assert "test_installer_verification_requires_a_temp_file" in row("INST-18")


def test_installer_error_banner_names_the_step():
    # Exercise the real handler and trap on an unguarded Bash builtin in isolation.
    handler = re.search(r"(?ms)^on_err\(\) \{.*?^\}\ntrap [^\n]+ ERR$", INSTALLER)
    assert handler
    script = "\n".join(
        [
            "set -Ee",
            "C_RED= C_RESET= CURRENT_STEP=Verify",
            handler[0],
            "false",
        ]
    )
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert result.returncode == 1
    title, detail, hint = result.stderr.strip().splitlines()
    assert 'installation failed during "Verify"' in title
    assert re.fullmatch(r"\s*line \d+, exit 1: false", detail)
    assert "--dry-run" in hint
    assert "test_installer_error_banner_names_the_step" in row("INST-18")
