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
"""Exercise schema drift on fresh low-preset renders and the reviewed baseline."""

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

from replicant.config.settings import VENDORS
from replicant.core.models import load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG

CATALOG = load_catalog(TECHNIQUE_CATALOG)
ROOT = Path(__file__).parents[1]


@pytest.fixture
def subset(monkeypatch):
    from tools import schema_drift as drift

    def forbidden(*args, **kwargs):
        pytest.fail("schema checks must stay offline")

    monkeypatch.setattr(Orchestrator, "run", forbidden)
    chosen = [CATALOG.by_id(k) for k in ("REP-001", "REP-028")]
    monkeypatch.setattr(
        drift, "load_catalog", lambda _: CATALOG.model_copy(update=dict(techniques=chosen))
    )
    return drift


def check(drift, monkeypatch, capsys, path, *args, code=0):
    monkeypatch.setattr(sys, "argv", ["schema_drift", "--baseline", str(path), *args])
    assert drift.main() == code
    out = capsys.readouterr()
    assert not out.err and all(
        x not in out.out for x in ("private-value", "10.20.", "203.0.113.", "CEF:")
    )
    data = json.loads(out.out)
    assert data["delivery"] == data["detection"] == "not_run"
    return data


def test_committed_baseline_covers_all_presets_and_matches_subset(
    subset, tmp_path, monkeypatch, capsys
):
    data = subset.read_baseline(subset.BASELINE)
    full = data.expand()
    assert sum(sum(row.values()) for row in full.values()) == 230280
    assert {tuple(key.split("/")[:2]) for key in full} == {
        (v, t.id) for v in VENDORS for t in CATALOG.techniques
    }
    current = subset.capture()
    assert current.expand() == {
        k: v for k, v in full.items() if k.split("/")[1] in ("REP-001", "REP-028")
    }
    baseline = tmp_path / "policy.json"
    baseline.write_text(current.model_dump_json())
    out = check(subset, monkeypatch, capsys, baseline)
    assert out["verdict"] == "match" and not out["differences"] and out["events"] == 336


@pytest.mark.parametrize(
    "fault,key,kind",
    [
        ("added", "reviewExtra", "added"),
        ("removed", "dpt", "removed"),
        ("number", "out", "type"),
        ("blank", "src", "type"),
        ("time", "rt", "type"),
        ("label", "cn1Label", "label"),
        ("partial", "in", "presence"),
        ("action", "act", "literal"),
    ],
)
def test_single_profile_field_drift(subset, tmp_path, monkeypatch, capsys, fault, key, kind):
    original = subset.capture()
    baseline = tmp_path / "policy.json"
    baseline.write_text(original.model_dump_json())
    render = Orchestrator.render_line
    n = 0

    def change(self, event):
        nonlocal n
        line = render(self, event)
        if self.profile.name != "paloalto" or event.log_type != "traffic":
            return line
        n += 1
        if fault == "added":
            return line + " reviewExtra=private-value"
        if fault == "removed":
            return re.sub(" dpt=[^ ]+", "", line)
        if n != 98:
            return line
        if fault == "number":
            return re.sub(" out=[^ ]+", " out=private-value", line)
        if fault == "time":
            return line.replace(f"rt={event.eventtime} ", f"rt={event.eventtime}000 ")
        if fault == "label":
            return line.replace("cn1Label=SessionID", "cn1Label=TunnelID")
        if fault == "blank":
            return re.sub(" src=[^ ]+", " src=", line)
        if fault == "action":
            return line.replace(" act=allow", " act=deny")
        return re.sub(" in=[^ ]+", "", line)

    monkeypatch.setattr(Orchestrator, "render_line", change)
    candidate = tmp_path / "candidate.json"
    data = check(subset, monkeypatch, capsys, baseline, "--write-candidate", str(candidate), code=1)
    assert data["verdict"] == "drift"
    (diff,) = data["differences"]
    assert diff["group"] == "paloalto/REP-001/traffic:forward@accept"
    assert diff["field"] == key and diff["kind"] == kind
    assert "private-value" not in candidate.read_text()
    assert subset.read_baseline(candidate) != original
    assert baseline.read_text() == original.model_dump_json()


def test_reject_repeated_key_in_baseline_and_preserve_candidate(
    subset, tmp_path, monkeypatch, capsys
):
    baseline = tmp_path / "bad.json"
    baseline.write_text('{"a":{"private-value":1,"private-value":2}}')
    assert check(subset, monkeypatch, capsys, baseline, code=2)["verdict"] == "inconclusive"
    baseline.write_text(subset.capture().model_dump_json())
    original = baseline.read_bytes()
    check(subset, monkeypatch, capsys, baseline, "--write-candidate", str(baseline), code=2)
    assert original == baseline.read_bytes()


def test_incomplete_inputs_and_ambiguous_shapes(subset, monkeypatch, tmp_path, capsys):
    data = subset.capture().model_dump()
    path = tmp_path / "bad.json"
    for bad in [
        dict(data, seed=1),
        dict(data, layouts=[]),
        dict(data, layouts=data["layouts"] * 2),
    ]:
        path.write_text(json.dumps(bad))
        check(subset, monkeypatch, capsys, path, code=2)
    path.write_text(json.dumps(data))
    render = Orchestrator.render_line
    monkeypatch.setattr(
        Orchestrator, "render_line", lambda self, e: render(self, e) + " src=private-value"
    )
    check(subset, monkeypatch, capsys, path, code=2)


def test_ci_checks_schema_on_every_run_before_upload():
    workflow = yaml.load(
        (ROOT / ".github/workflows/offline-regression.yml").read_text(), Loader=yaml.BaseLoader
    )
    steps = workflow["jobs"]["regression"]["steps"]
    step = next(s for s in steps if "tools.schema_drift" in s.get("run", ""))
    assert "if" not in step and "continue-on-error" not in step
    assert "set -o pipefail" in step["run"] and "tee out/schema-drift.json" in step["run"]
    assert "--write-candidate" not in step["run"]
    assert steps.index(step) < len(steps) - 1 and steps[-1]["if"] == "always()"


def test_layout_drift_includes_changed_cooccurrence_and_new_actions():
    from collections import Counter

    from tools.schema_drift import compare

    a = ("a", "text")
    b = ("b", "text")
    c = ("c", "text")
    d = ("d", "text")
    first = Counter({(a, b): 1, (c, d): 1})
    second = Counter({(a, c): 1, (b, d): 1})
    assert compare({"x": first}, {"x": second}) == [dict(group="x", kind="combination")]
    diff = compare({"x": first}, {"y": first})
    assert [row["kind"] for row in diff] == ["removed_group", "added_group"]


def test_renderer_version_change_requires_review(subset):
    old = subset.capture().expand()
    render = Orchestrator.render_line
    with pytest.MonkeyPatch.context() as patch:

        def different(self, event):
            return render(self, event).replace("|PAN-OS|11.1.2|", "|PAN-OS|11.1.3|")

        patch.setattr(Orchestrator, "render_line", different)
        new = subset.capture().expand()
    diffs = subset.compare(old, new)
    assert diffs and all(d["field"] == "device_version" and d["kind"] == "literal" for d in diffs)
