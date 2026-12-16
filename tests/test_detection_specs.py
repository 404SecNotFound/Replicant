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
"""Reference detection specs stay in sync with the catalog (roadmap item 8).

A spec that names a rule id, use case, ATT&CK technique, transferability or preset
the catalog no longer holds is worse than no spec: it reads as authoritative and
is wrong. These guards are table-authoritative (they parse the spec's own header
table, not just search the prose) and generic (every REP-*.md is checked), so a
new spec is guarded the moment it lands, and a catalog change that a spec does not
follow turns the suite red.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

import pytest

from replicant.core.models import load_catalog
from replicant.resources import TECHNIQUE_CATALOG
from replicant.scenario.distributions import shannon_entropy

CATALOG = load_catalog(TECHNIQUE_CATALOG)
SPECS = Path(__file__).resolve().parents[1] / "docs" / "detection-specs"
CATALOG_IDS = {t.id for t in CATALOG.techniques}
SPEC_FILES = sorted(SPECS.glob("REP-*.md"))
_ATTACK = re.compile(r"T\d{4}(?:\.\d+)?")


def _header_table(spec_text: str) -> dict[str, str]:
    """Parse the leading `| key | value |` table into a dict.

    Reads the first contiguous block of table rows (the header table) and stops,
    so later tables (presets) do not pollute it. Skips the empty header row and
    the `---` separator.
    """

    table: dict[str, str] = {}
    started = False
    for line in spec_text.splitlines():
        if line.startswith("|"):
            started = True
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 2 and cells[0] and set(cells[0]) != {"-"}:
                table[cells[0]] = cells[1]
        elif started:
            break
    return table


def test_a_spec_exists_so_these_guards_are_not_vacuous() -> None:
    # The glob-driven tests below pass trivially on an empty match set; pin that
    # the pilot spec is present so they are actually exercising something.
    assert (SPECS / "REP-001.md").exists()
    assert SPEC_FILES


@pytest.mark.parametrize("spec_path", SPEC_FILES, ids=lambda p: p.stem)
def test_spec_header_matches_the_catalog(spec_path: Path) -> None:
    technique = CATALOG.by_id(spec_path.stem)  # raises if the file is not a real id
    table = _header_table(spec_path.read_text(encoding="utf-8"))
    assert table.get("Rule id") == technique.ndr_rule
    assert table.get("Use case") == technique.ndr_uc
    assert table.get("Technique", "").startswith(technique.id)
    # Exact ATT&CK set: catches a spec that still names a technique the catalog
    # dropped, not just one that omits a current technique.
    spec_techs = set(_ATTACK.findall(table.get("ATT&CK", "")))
    assert spec_techs == set(technique.attack.techniques), (spec_path.stem, spec_techs)
    # Transferability read from the header cell, not matched anywhere in prose.
    assert technique.transferability in table.get("Transferability", "")


def test_rep001_spec_cites_its_catalog_presets() -> None:
    """The load-bearing numbers: a preset change that the spec does not follow
    (interval, ports) turns this red. Proposed rule cutoffs are separate."""

    technique = CATALOG.by_id("REP-001")
    spec = (SPECS / "REP-001.md").read_text(encoding="utf-8")
    for intensity in ("low", "medium", "high"):
        interval = technique.params[intensity]["interval_s"]
        assert f"{interval} s" in spec, (intensity, interval)
    for port in technique.distributions["dpt_choices"]:
        assert str(port) in spec, port


def test_rep011_spec_cites_its_catalog_presets() -> None:
    """The gap between logins is window / logins, and the spec's distance table
    is derived from it; a preset change the spec does not follow turns this red."""

    technique = CATALOG.by_id("REP-011")
    spec = (SPECS / "REP-011.md").read_text(encoding="utf-8")
    for intensity in ("low", "medium", "high"):
        preset = technique.params[intensity]
        gap = preset["window_min"] * 60 // preset["logins"]
        assert f"{gap} s (window_min {preset['window_min']})" in spec, (intensity, gap)


def test_rep016_spec_cites_its_catalog_presets() -> None:
    technique = CATALOG.by_id("REP-016")
    spec = (SPECS / "REP-016.md").read_text(encoding="utf-8")
    for intensity in ("low", "medium", "high"):
        preset = technique.params[intensity]
        per, epochs = preset["domains_per_epoch"], preset["epochs"]
        assert f"{per} x {epochs} = {per * epochs}" in spec, intensity
        assert f"| {preset['nx_ratio']}" in spec, intensity
        lo, hi = preset["label_len"]
        assert f"{lo} to {hi}" in spec, intensity


def test_rep020_spec_cites_its_catalog_presets() -> None:
    technique = CATALOG.by_id("REP-020")
    spec = (SPECS / "REP-020.md").read_text(encoding="utf-8")
    for intensity in ("low", "medium", "high"):
        preset = technique.params[intensity]
        row = f"| {intensity} | {preset['baseline_domains']} | {preset['hosts']} | " f"about"
        assert row in spec, intensity
        assert f"(window_min {preset['window_min']}) | {preset['novel_domains']} |" in spec


# -- the drafts' findings are claims about the engine, so they are measured -------


def _plan(tid: str, intensity: str, seed: int):  # type: ignore[no-untyped-def]
    from replicant.entities.model import EntityModel
    from replicant.scenario.engine import ScenarioEngine

    return ScenarioEngine().plan(
        CATALOG.by_id(tid), intensity, EntityModel.build(), seed, anchor_epoch=1_800_000_000
    )


@pytest.mark.parametrize("intensity", ["low", "medium", "high"])
def test_rep020_requires_history_to_separate_matched_names(intensity: str) -> None:
    for seed in range(1, 21):
        plan = _plan("REP-020", intensity, seed)
        n = int(plan.effective_params["baseline_domains"])
        history, window = plan.events[:n], plan.events[n:]
        names = {e.extra["qname"] for e in history}
        assert len(names) == n
        assert window[0].eventtime - history[-1].eventtime >= 300
        assert len(window) == 2 * plan.effective_params["novel_domains"]
        for first, second in zip(window[::2], window[1::2], strict=True):
            assert first.eventtime == second.eventtime and first.src == second.src
            assert (first.extra["qname"] in names) != (second.extra["qname"] in names)


@pytest.mark.parametrize("intensity", ["low", "medium", "high"])
def test_rep016_spec_benign_stream_description_still_holds(intensity: str) -> None:
    """The REP-016 draft describes the benign stream as the same host's resolver
    traffic at the attack's volume, with an NXDOMAIN share of 0.02 to 0.08 over
    at most 5 repeating names, and places min_nx_ratio = 0.25 between that and
    the host's share on a default run (0.48 to 0.54). If the engine changes any
    of that, this goes red and the spec's threshold section must be rewritten.

    It did exactly that once: the first draft described a 12 record, all
    NXDOMAIN trickle, and the 2026-11 catalog review replaced it."""

    spec = (SPECS / "REP-016.md").read_text(encoding="utf-8")
    assert "min_nx_ratio    := 0.25" in spec
    means = []
    for seed in range(1, 21):
        events = _plan("REP-016", intensity, seed).events
        attack = [e for e in events if e.control == "positive"]
        benign = [e for e in events if e.control != "positive"]
        assert len(benign) == len(attack), (intensity, seed, len(benign))
        assert {e.src for e in benign} == {e.src for e in attack}, (intensity, seed)
        failed = [e for e in benign if e.extra["rcode"] == "NXDOMAIN"]
        assert 0.02 <= len(failed) / len(benign) <= 0.08, (intensity, seed, len(failed))
        labels = {e.extra["qname"].split(".")[0] for e in failed}
        assert {"wpad", "isatap"} & labels and len(labels) <= 5, (intensity, seed, labels)
        failed_labels = {
            e.extra["qname"].split(".")[0] for e in attack if e.extra["rcode"] == "NXDOMAIN"
        }
        means.append(math.fsum(map(shannon_entropy, failed_labels)) / len(failed_labels))
        host_share = sum(e.extra["rcode"] == "NXDOMAIN" for e in events) / len(events)
        assert 0.48 <= host_share <= 0.54, (intensity, seed, host_share)
    [row] = [line for line in spec.splitlines() if line.startswith(f"| {intensity} |")]
    assert row.endswith(f"| {min(means):.2f} |"), (
        intensity,
        means.index(min(means)) + 1,
        min(means),
    )


def test_spec_index_matches_the_catalog() -> None:
    index = (SPECS / "README.md").read_text(encoding="utf-8")
    for spec_path in SPEC_FILES:
        technique = CATALOG.by_id(spec_path.stem)
        assert spec_path.name in index, spec_path.name
        assert technique.ndr_rule in index, technique.ndr_rule
        assert technique.ndr_uc in index, technique.ndr_uc


def test_specs_carry_no_typographic_dashes() -> None:
    # ~/.claude and repo CLAUDE.md both forbid em/en dashes in docs.
    for spec_path in [*SPEC_FILES, SPECS / "README.md"]:
        text = spec_path.read_text(encoding="utf-8")
        assert "—" not in text, f"em-dash in {spec_path.name}"
        assert "–" not in text, f"en-dash in {spec_path.name}"


@pytest.mark.parametrize("spec_path", SPEC_FILES, ids=lambda p: p.stem)
def test_pilot_header_names_the_rendered_fortigate_action(spec_path: Path) -> None:
    from replicant.core.orchestrator import Orchestrator
    from replicant.validation.sources.file import parse_cef_line

    header = _header_table(spec_path.read_text())["Pilot native mapping"]
    action = re.search(r"`(\w+)=([^`]+)`", header)
    signature = re.search(r"CEF signature (\d+)", header)
    assert action and signature
    orch = Orchestrator(CATALOG)
    for event in _plan(spec_path.stem, "low", 1337).events:
        record = parse_cef_line(orch.render_line(event))
        assert record["signature_id"] == signature[1]
        assert record.get(action[1]) == action[2], header


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
def test_normalization_table_matches_local_cef(vendor: str) -> None:
    from replicant.config.settings import Settings
    from replicant.core.orchestrator import Orchestrator
    from replicant.validation.sources.file import parse_cef_line

    index = (SPECS / "README.md").read_text()
    rows = [r for r in index.splitlines() if r.startswith(f"| `{vendor}` |")]
    assert len(rows) == 1
    _, key, unit, tcp, udp = (s.strip(" `") for s in rows[0].strip("|").split("|"))
    scale = {"seconds": 1, "milliseconds": 1000}[unit]
    orch = Orchestrator(CATALOG, Settings(vendor=vendor))
    protocols = set()
    for path in SPEC_FILES:
        for event in _plan(path.stem, "low", 1337).events:
            record = parse_cef_line(orch.render_line(event))
            assert int(record[key]) == event.eventtime * scale, path.stem
            if event.proto in (6, 17):
                protocols.add(event.proto)
                assert record["proto"] == {6: tcp, 17: udp}[event.proto]
    assert protocols == {6, 17}


@pytest.mark.parametrize("technique", ["REP-011", "REP-016", "REP-020"])
def test_draft_offline_examples_reproduce_the_plan(
    technique: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Compare all file rows, reuniting REP-016's separately rendered controls."""
    import json
    import shlex
    from collections import Counter

    from replicant.cli.app import main

    monkeypatch.chdir(tmp_path)
    spec = (SPECS / f"{technique}.md").read_text()
    output = []
    validation = []
    for line in spec.splitlines():
        if line.startswith(f"replicant run {technique} ") and "--no-send" in line:
            args = shlex.split(line)[1:]
            assert "--no-send" in args
            path = Path(args[args.index("--to-file") + 1])
            assert path.resolve().parent == tmp_path
            assert main(args) == 0
            output.extend(path.read_text().splitlines())
        elif line.startswith(f"replicant validate {technique} "):
            validation.append(shlex.split(line)[1:])
    assert output
    (args,) = validation
    assert args[args.index("--tier") + 1] == "plan"
    capsys.readouterr()
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["dimensions"]["detection"] == "not_run"
    pack = Path(data["evidence_path"])
    cef = (pack / "telemetry.cef").read_text().splitlines()
    assert len(output) == len(cef) == data["expected_events"]
    assert Counter(output) == Counter(cef)
    assert "--seed" in args and "--vendor" in args


@pytest.mark.parametrize("vendor", ["fortigate", "paloalto", "checkpoint"])
def test_rep011_documented_success_filter_selects_the_logins(vendor: str) -> None:
    from replicant.config.settings import Settings
    from replicant.core.orchestrator import Orchestrator
    from replicant.validation.sources.file import parse_cef_line

    spec = (SPECS / "REP-011.md").read_text()
    rows = [r for r in spec.splitlines() if r.startswith("| successful login |")]
    assert len(rows) == 1
    columns = ["fortigate", "paloalto", "checkpoint"]
    cells = re.findall(r"`(\w+)=([^`]+)`", rows[0])
    key, value = cells[columns.index(vendor)]
    orch = Orchestrator(CATALOG, Settings(vendor=vendor))
    for event in _plan("REP-011", "high", 1337).events:
        record = parse_cef_line(orch.render_line(event))
        assert record.get(key) == value
