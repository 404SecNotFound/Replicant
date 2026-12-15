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
"""Check operator instructions offline. Never dispatch a documented live command."""

import re
import shlex
from collections import Counter
from itertools import pairwise
from pathlib import Path

from replicant.cli.app import build_parser, main
from replicant.config.settings import parse_anchor, stale_anchor_warning
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.core.pacing import compress_timeline
from replicant.resources import TECHNIQUE_CATALOG

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "tasks/lab-test-runbook.md").read_text()
UAT = (ROOT / "tasks/uat-plan.md").read_text()
SPEC = (ROOT / "docs/detection-specs/REP-001.md").read_text()
ORCH = Orchestrator(load_catalog(TECHNIQUE_CATALOG))


def commands(section):
    for line in section.replace("\\\n", " ").splitlines():
        if line.startswith("replicant run REP-001 "):
            args = shlex.split(line, comments=True)[1:]
            # Replace the shell placeholders for argument parsing only.
            opts = build_parser().parse_args(["514" if v == "$PORT" else v for v in args])
            yield args, opts


def events(opts):
    plan = ORCH.build_plan(
        RunRequest(
            technique_id=opts.id,
            intensity=opts.intensity,
            controls=opts.controls,
            seed=opts.seed,
            duration=opts.duration,
            no_send=True,
        )
    )
    return compress_timeline(plan.events, opts.speed)


def test_runbook_offline_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REPLICANT_CONFIG_DIR", str(tmp_path / "config"))
    section = GUIDE.split("## 0.", 1)[1].split("## Lab prerequisites", 1)[0]
    files = {}
    for args, opts in commands(section):
        assert opts.no_send and not opts.host and not opts.profile
        assert opts.vendor == "fortigate" and opts.seed == 1337
        assert re.fullmatch(r"\./pf-(?:mark|plain|both|pos|neg)\.log", opts.to_file)
        assert main(args) == 0
        files[Path(opts.to_file).stem] = Path(opts.to_file).read_text().splitlines()
    marked = files["pf-mark"]
    ids = [re.search(r"flexString1=(RUN-[A-Za-z0-9-]+)", e) for e in marked]
    assert all(ids) and len({m[1] for m in ids}) == 1
    assert f"all lines ({len(marked)})" in section
    assert all("flexString1Label=ReplicantSynthetic" in e for e in marked)
    assert len(files["pf-plain"]) == len(marked)
    assert all("flexString1" not in e for e in files["pf-plain"])
    both, pos, neg = (len(files[f"pf-{name}"]) for name in ("both", "pos", "neg"))
    assert pos == neg == 16 and f"{both} = {pos} + {neg}" in section
    assert Counter(files["pf-both"]) == Counter(files["pf-pos"] + files["pf-neg"])


def test_current_and_historical_examples_are_distinct():
    section = GUIDE.split("## Phase 2", 1)[1].split("## Phase 3", 1)[0]
    default, now, old = [opts for _, opts in commands(section)]
    assert default.anchor is None and now.anchor == "now"
    assert old.anchor and old.anchor != "now" and old.mark_synthetic
    assert stale_anchor_warning(parse_anchor(old.anchor), sending=True)
    uat = next(line for line in UAT.splitlines() if line.startswith("| SIEM-06 |"))
    assert f"--anchor {old.anchor}" in uat


def test_both_pilot_guides_meet_export_reviewer_requirements():
    phase = GUIDE.split("## Phase 4", 1)[1].split("## Phase 5", 1)[0]
    for section in [phase, SPEC]:
        pair = [opts for _, opts in commands(section)]
        assert [o.controls for o in pair] == ["positive", "negative"]
        for o in pair:
            assert o.anchor == "now" and o.vendor == "fortigate"
            assert o.mark_synthetic and not o.no_marker and not o.no_send
            assert o.pace == "plan" and o.speed == 1 and o.seed == 1337
            assert o.intensity == "medium" and o.duration == "15m"
            assert len(events(o)) == 16


def test_timing_table_matches_the_paced_positive_stream():
    section = GUIDE.split("## Phase 6", 1)[1]
    cases = ["TF-01", "TF-02", "TF-05", "TF-06"]
    for case, (_, opts) in zip(cases, commands(section), strict=True):
        assert opts.controls == "positive" and opts.seed == 1337 and opts.vendor == "fortigate"
        assert opts.anchor == "now" and opts.pace == ("burst" if case == "TF-01" else "plan")
        assert opts.speed == (60 if case == "TF-05" else 1)
        times = [e.eventtime for e in events(opts)]
        gaps = [b - a for a, b in pairwise(times)]
        assert (
            f"| {case} | {len(times)} | {times[-1]-times[0]} | " f"{min(gaps)} to {max(gaps)} |"
        ) in section
        if case == "TF-06":
            assert opts.intensity == "medium" and opts.duration == "2h"
            preset = ORCH.catalog.by_id(opts.id).preset(opts.intensity)
            row = next(line for line in UAT.splitlines() if line.startswith("| TF-06 |"))
            assert f'{preset["interval_s"]} seconds' in row


def test_workflow_index_links_to_checkout_helpers():
    section = (
        (ROOT / "README.md")
        .read_text()
        .split("## Workflows for detection engineers", 1)[1]
        .split("\n## ", 1)[0]
    )
    guides = re.findall(r"\]\(([^)]+\.md)\)", section)
    assert set(guides) >= {
        "tools/regression.md",
        "tools/specificity.md",
        "tools/coverage_snapshot.md",
        "docs/detection-specs/pilot-review.md",
    }
    for guide in guides:
        assert (ROOT / guide).is_file()


def test_readme_timing_examples_match_rendered_timestamps(tmp_path, monkeypatch, capsys):
    from replicant.validation.sources.file import parse_cef_line

    monkeypatch.chdir(tmp_path)
    section = (ROOT / "README.md").read_text().split("### Duration", 1)[1].split("## Roadmap")[0]
    examples = list(commands(section))
    assert len(examples) == 4
    for args, opts in examples:
        assert opts.no_send and not opts.host and not opts.profile
        assert opts.controls == "positive" and opts.intensity == "medium" and opts.seed == 1337
        assert opts.vendor == "fortigate" and opts.pace == "plan"
        assert re.fullmatch(r"\./[a-z0-9-]+\.log", opts.to_file)
        assert main(args) == 0
        message = " ".join(capsys.readouterr().out.split())
        assert "no collector wait" in message and "will take" not in message
        output = Path(opts.to_file)
        times = [
            int(parse_cef_line(line)["FTNTFGTeventtime"])
            for line in output.read_text().splitlines()
        ]
        gaps = [b - a for a, b in pairwise(times)]
        assert (
            f"| `{output.name}` | {len(times)} | {times[-1]-times[0]} | "
            f"{min(gaps)} to {max(gaps)} |"
        ) in section
    assert {(o.duration, o.speed) for _, o in examples} == {
        (None, 1),
        ("2h", 1),
        (None, 6),
        (None, 60),
    }


def test_readme_uses_current_test_commands_without_frozen_totals():
    section = (
        (ROOT / "README.md")
        .read_text()
        .split("## Determinism and testing")[1]
        .split("## Roadmap")[0]
    )
    assert not re.search(r"[\d,]+ (?:frontend )?tests\b", section)
    assert "pytest" in section and "npm test" in section
    assert "mypy replicant tools experiments/typesafe/run.py" in section
