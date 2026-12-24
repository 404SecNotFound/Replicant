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
"""The executive summary must keep lab, local and historical evidence separate."""

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from replicant.config.settings import Settings
from replicant.core.models import RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.resources import TECHNIQUE_CATALOG
from tests.test_rep001_pilot import NOW, independent_scope, make_pair
from tools import specificity
from tools.coverage_snapshot import snapshot


def generate(root, ingest=False, drop=False):
    orch = Orchestrator(load_catalog(TECHNIQUE_CATALOG), Settings(manifest_dir=str(root / "logs")))
    result = orch.validate(
        RunRequest(technique_id="REP-011", intensity="low", seed=1337, no_send=True),
        tier="ingest" if ingest else "plan",
        ingest_transport="tcp",
        evidence_root=root,
        _drop_last_observed=drop,
    )
    return Path(result.evidence_path)


def run(root, out, monkeypatch, capsys, *opts, expected=0):
    from tools.validation_report import main

    monkeypatch.setattr(
        sys, "argv", ["validation_report", str(root), "--out", str(out), *map(str, opts)]
    )
    capsys.readouterr()
    code = main()
    io = capsys.readouterr()
    assert code == expected and "private-value" not in (io.err + io.out)
    if code == 2:
        return
    assert {p.name for p in out.iterdir()} == {"executive.html", "analyst.html"}
    pages = [(out / name).read_text() for name in ("executive.html", "analyst.html")]
    for page in pages:
        assert "<script" not in page and "private-value" not in page
        assert "default-src 'none'" in page and "@media print" in page
        assert not any(s in page for s in ("10.20.", "203.0.113.", "fixture rule", str(root)))
        assert "UTC" in page and "30 days" in page
    assert "RUN-" not in pages[0]
    return pages


def test_local_plan_cannot_imply_receipt_or_alerts(tmp_path, monkeypatch, capsys):
    pack = generate(tmp_path)
    before = {f.name: f.read_bytes() for f in pack.iterdir()}
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys)
    for page in (brief, detail):
        assert "No current loopback measurements" in page
        assert "Lab rule outcome" in page and "Not measured" in page
    assert pack.name in detail and "parser-only" in detail and "REP-011" in detail
    assert before == {f.name: f.read_bytes() for f in pack.iterdir()}


def test_per_run_failure_survives_a_second_pass(tmp_path, monkeypatch, capsys):
    failed = generate(tmp_path, True, True)
    good = generate(tmp_path, True)
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys)
    assert brief.count("1 passed · 1 failed") == 2
    assert failed.name in detail and good.name in detail and "fail_no_events" in detail
    assert "Inspect failed runs" in detail


def test_stale_and_invalid_cannot_become_current(tmp_path, monkeypatch, capsys):
    old = generate(tmp_path)
    bad = generate(tmp_path)
    (bad / "result.json").write_text('{"private-value":1,"private-value":2}')
    now = int(time.time())
    monkeypatch.setattr(time, "time", lambda: now + 31 * 86400)
    brief, detail = run(tmp_path, tmp_path / "reports", monkeypatch, capsys, expected=1)
    assert "No current local runs" in brief and "1 stale" in brief and "1 excluded" in brief
    assert old.name in detail and "Stale" in detail and "age" in detail and bad.name in detail


def test_missing_profile_and_existing_output(tmp_path, monkeypatch, capsys):
    generate(tmp_path)
    dest = tmp_path / "reports"
    brief, _ = run(tmp_path, dest, monkeypatch, capsys, "--vendor", "paloalto")
    assert "No current local runs" in brief and "paloalto" in brief
    before = (dest / "executive.html").read_bytes()
    run(tmp_path, dest, monkeypatch, capsys, expected=2)
    assert (dest / "executive.html").read_bytes() == before


@pytest.mark.parametrize("fault", ["pass", "stale", "partial", "scope"])
def test_private_pair_is_scoped_and_redacted(tmp_path, monkeypatch, capsys, fault):
    root = tmp_path / "packs"
    root.mkdir()
    pilot = tmp_path / "private-value"
    pilot.mkdir()
    make_pair(pilot)
    scope = pilot / "scope.json"
    data = json.loads(scope.read_bytes())
    data["owner"] = "<script>private-value</script>"
    scope.write_text(json.dumps(data))
    current = pilot / "current.json"
    current.write_bytes(scope.read_bytes())
    baseline = snapshot(root, "fortigate", NOW - 4100, 30)
    if fault == "stale":
        baseline["as_of"] = NOW
    if fault == "partial":
        (pilot / "negative.json").write_text("{}")
    if fault == "scope":
        current.write_text(json.dumps(dict(data, owner="different")))
    (pilot / "baseline.json").write_text(json.dumps(baseline))
    monkeypatch.setattr(time, "time", lambda: NOW)
    brief, detail = run(
        root,
        tmp_path / "reports",
        monkeypatch,
        capsys,
        "--pilot",
        pilot,
        "--current-scope",
        current,
    )
    label = {"pass": "Passed", "stale": "Stale", "scope": "Stale", "partial": "Inconclusive"}[fault]
    for page in (brief, detail):
        assert f"Lab rule outcome</dt><dd>{label}</dd>" in page
        assert "RUN-20250616" not in page


@pytest.fixture(scope="module")
def examples(tmp_path_factory):
    root = tmp_path_factory.mktemp("examples")
    data, truth, events = specificity._fixture(1337)
    (root / "reference.json").write_text(specificity.reference(data).model_dump_json())
    specificity._exercise(root, data, truth, events)
    return root


@pytest.mark.parametrize(
    ("case", "age", "label"),
    [
        ("unchanged", 0, "0 of 12"),
        ("noisy", 0, "12 false alerts"),
        ("missed", 0, "6 of 12"),
        ("incomplete", 0, "Inconclusive"),
        ("unchanged", 31, "Stale"),
        ("unchanged", -1, "Inconclusive"),
    ],
)
def test_numeric_fixture_never_promotes_lab_status(
    tmp_path, examples, monkeypatch, capsys, case, age, label
):
    observed = int(time.time()) - age * 86400
    pages = run(
        tmp_path,
        tmp_path / "reports",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / (case + ".json"),
        "--observed-at",
        observed,
    )
    for page in pages:
        assert label in page and "Lab rule outcome</dt><dd>Not measured</dd>" in page
        if age or case == "incomplete":
            assert "of 12" not in page
    if case == "missed":
        assert all("6 newly missed cases" in page for page in pages)
    if case == "noisy":
        assert all("6 benign entities with increased alerts" in page for page in pages)
        assert "scheduled_service" in pages[1] and "scheduled_service" not in pages[0]


def test_unpaired_inputs_do_not_write_a_partial_report(tmp_path, monkeypatch, capsys):
    out = tmp_path / "reports"
    run(tmp_path, out, monkeypatch, capsys, "--pilot", tmp_path / "private-value", expected=2)
    assert not out.exists()


def utc(epoch):
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


@pytest.mark.parametrize(("age", "due"), [(23 * 86400, 0), (23 * 86400 + 1, 1), (30 * 86400, 1)])
def test_exact_first_stale_second(tmp_path, monkeypatch, capsys, age, due):
    pack = generate(tmp_path)
    ended = int(
        datetime.fromisoformat(
            json.loads((pack / "manifest.json").read_bytes())["ended_at"]
        ).timestamp()
    )
    now = ended + age
    monkeypatch.setattr(time, "time", lambda: now)
    brief, detail = run(tmp_path, tmp_path / "review", monkeypatch, capsys, "--warn-days", 7)
    expiry = utc(ended + 30 * 86400 + 1)
    for page in (brief, detail):
        assert f"<td>Plan only</td><td>1</td><td>{due}</td><td>{expiry}</td>" in page
        assert ("Refresh due evidence" in page) == bool(due)
    assert detail.count(expiry) > brief.count(expiry)
    assert pack.name in detail


def test_exclude_stale_receipt_and_keep_failure_deadline(tmp_path, monkeypatch, capsys):
    start = 1800000000

    def capture(at, drop=False):
        with monkeypatch.context() as ctx:
            ctx.setattr(
                "replicant.core.orchestrator.now_dubai_iso",
                lambda: datetime.fromtimestamp(at, UTC).isoformat(),
            )
            return generate(tmp_path, True, drop)

    capture(start - 100)
    capture(start, True)
    capture(start + 50)
    broken = capture(start + 5)
    (broken / "REPORT.md").write_text("private-value")
    monkeypatch.setattr(time, "time", lambda: start + 30 * 86400)
    brief, detail = run(tmp_path, tmp_path / "review", monkeypatch, capsys, "--warn-days", 1)
    for page in (brief, detail):
        assert f"<td>Ingest</td><td>2</td><td>2</td><td>{utc(start+30*86400+1)}</td>" in page
        assert "2 stale" in page and "Investigate" in page
        assert utc(start + 30 * 86400 + 6) not in page
    assert utc(start + 30 * 86400 + 51) in detail


def test_benchmark_and_pair_have_separate_clocks(tmp_path, examples, monkeypatch, capsys):
    root = tmp_path / "packs"
    root.mkdir()
    pilot = tmp_path / "private-value"
    pilot.mkdir()
    make_pair(pilot)
    (pilot / "baseline.json").write_text(json.dumps(snapshot(root, "fortigate", NOW - 4100, 30)))
    monkeypatch.setattr(time, "time", lambda: NOW)
    observed = NOW - 30 * 86400
    pages = run(
        root,
        tmp_path / "review",
        monkeypatch,
        capsys,
        "--pilot",
        pilot,
        "--current-scope",
        independent_scope(pilot),
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--observed-at",
        observed,
        "--warn-days",
        7,
    )
    for page in pages:
        assert f"<td>Synthetic comparison</td><td>1</td><td>1</td><td>{utc(NOW+1)}</td>" in page
        assert f"<td>Lab pair</td><td>1</td><td>0</td><td>{utc(NOW-3100+30*86400+1)}</td>" in page
        assert "6 newly missed cases" in page


def test_no_deadline_for_expired_or_unmeasured_inputs(tmp_path, examples, monkeypatch, capsys):
    monkeypatch.setattr(time, "time", lambda: NOW)
    pages = run(
        tmp_path,
        tmp_path / "review",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--observed-at",
        NOW - 30 * 86400 - 1,
    )
    for page in pages:
        assert "No current evidence has a deadline" in page
        assert "Refresh due evidence" not in page and "6 newly missed" not in page


@pytest.mark.parametrize(
    "earlier,label",
    [(NOW - 30 * 86400 - 1, "Stale"), (NOW + 1, "Inconclusive"), (0, "Inconclusive")],
)
def test_later_option_cannot_hide_an_unusable_clock(
    tmp_path, examples, monkeypatch, capsys, earlier, label
):
    monkeypatch.setattr(time, "time", lambda: NOW)
    pages = run(
        tmp_path,
        tmp_path / "review",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--seed",
        1337,
        "--observed-at",
        earlier,
        "--observed-at",
        NOW,
    )
    for page in pages:
        assert label + ". A comparison" in page
        assert "No current evidence has a deadline" in page and "6 newly missed" not in page


@pytest.mark.parametrize("reverse", [True, False])
def test_oldest_clock_sets_the_warning_in_either_order(
    tmp_path, examples, monkeypatch, capsys, reverse
):
    monkeypatch.setattr(time, "time", lambda: NOW)
    stamps = sorted([NOW, NOW - 30 * 86400], reverse=reverse)
    pages = run(
        tmp_path,
        tmp_path / "review",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--observed-at",
        stamps[0],
        "--observed-at",
        stamps[1],
    )
    for page in pages:
        assert f"<td>Synthetic comparison</td><td>1</td><td>1</td><td>{utc(NOW+1)}</td>" in page
        assert "6 newly missed" in page


@pytest.mark.parametrize("role", ["Baseline", "Candidate"])
@pytest.mark.parametrize(
    "offset,status", [(-30 * 86400, "Current"), (-30 * 86400 - 1, "Stale"), (1, "Invalid")]
)
def test_independent_rule_clocks(tmp_path, examples, monkeypatch, capsys, offset, status, role):
    monkeypatch.setattr(time, "time", lambda: NOW)
    stamps = [NOW + offset, NOW] if role == "Baseline" else [NOW, NOW + offset]
    pages = run(
        tmp_path,
        tmp_path / "review",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--rules-observed-at",
        *stamps,
        "--seed",
        1337,
    )
    for page in pages:
        assert f"<td>{role}</td><td>{status}</td>" in page
        assert f"<td>Current</td><td>{utc(NOW)}</td>" in page
        assert "Lab rule outcome</dt><dd>Not measured" in page
        if status == "Current":
            assert f"<td>Synthetic comparison</td><td>1</td><td>1</td><td>{utc(NOW+1)}</td>" in page
            assert "6 newly missed" in page
        else:
            assert "No current evidence has a deadline" in page and "6 newly missed" not in page
            if status == "Invalid":
                assert utc(NOW + offset) not in page


@pytest.mark.parametrize(
    "options",
    [
        ("--observed-at", NOW, "--rules-observed-at", NOW, NOW),
        ("--rules-observed-at", NOW, NOW, "--rules-observed-at", NOW, NOW),
        ("--warn-days", -1, "--warn-days", 7),
        ("--max-days", 1, "--max-days", 30),
        ("--vendor", "checkpoint", "--vendor", "fortigate"),
        ("--seed", 42, "--seed", 1337),
        ("--rules", "private-value", "private-value"),
        ("--out", "private-value"),
    ],
)
def test_ambiguous_options_write_neither_page(tmp_path, examples, monkeypatch, capsys, options):
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "review"
    run(
        tmp_path,
        out,
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        *options,
        expected=2,
    )
    assert not out.exists() and not (tmp_path / "private-value").exists()


def test_pair_clocks_require_exports(tmp_path, monkeypatch, capsys):
    out = tmp_path / "review"
    run(tmp_path, out, monkeypatch, capsys, "--rules-observed-at", NOW, NOW, expected=2)
    assert not out.exists()


def test_negative_warning_does_not_write(tmp_path, monkeypatch, capsys):
    out = tmp_path / "review"
    run(tmp_path, out, monkeypatch, capsys, "--warn-days", -1, expected=2)
    assert not out.exists()


@pytest.mark.parametrize(("seconds", "late"), [(1368, 2), (1369, 0)])
def test_report_distinguishes_existing_limits_from_regression(
    tmp_path, examples, monkeypatch, capsys, seconds, late
):
    pages = run(
        tmp_path,
        tmp_path / "report",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "unchanged.json",
        "--observed-at",
        int(time.time()),
        "--max-delay-seconds",
        seconds,
        "--max-positive-repeats",
        0,
        "--max-false-alerts",
        5,
        "--max-missed-positives",
        0,
    )
    for page in pages:
        assert "No relative regression" in page
        assert (
            f"<td>First alert (seconds)</td><td>{seconds}</td><td>1369</td><td>{late} of 12" in page
        )
        assert "<td>Repeat alerts</td><td>0</td><td>0</td><td>0 of 12" in page
        assert "<td>False alerts</td><td>5</td><td>6</td><td>Exceeded" in page
        assert "<td>Missed positives</td><td>0</td><td>0</td><td>Within limit" in page
        assert "Review the exceeded candidate limits" in page
        assert "Lab rule outcome</dt><dd>Not measured" in page


def test_report_keeps_regression_even_when_limits_pass(tmp_path, examples, monkeypatch, capsys):
    pages = run(
        tmp_path,
        tmp_path / "report",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "missed.json",
        "--observed-at",
        int(time.time()),
        "--max-missed-positives",
        6,
        "--max-positive-repeats",
        0,
    )
    for page in pages:
        assert "<h3>Regression</h3>" in page and "6 newly missed" in page
        assert "<td>Repeat alerts</td><td>0</td><td>0</td><td>0 of 6" in page
        assert "Review the exceeded candidate limits" not in page


@pytest.mark.parametrize("empty", [True, False])
def test_report_repeats_and_unmeasured_delay_are_private(
    tmp_path, examples, monkeypatch, capsys, empty
):
    case = next(c for c in specificity._fixture(1337)[1]["cases"] if c["positive"])
    for name in ("reference", "unchanged"):
        data = json.loads((examples / f"{name}.json").read_bytes())
        if empty:
            data["alerts"] = []
        elif name == "unchanged":
            hit = next(
                a for a in data["alerts"] if all(a[k] == case[k] for k in ("src", "dst", "dpt"))
            )
            data["alerts"].append(dict(hit, alert_id="private-value"))
        (tmp_path / name).write_text(json.dumps(data))
    pages = run(
        tmp_path,
        tmp_path / "report",
        monkeypatch,
        capsys,
        "--rules",
        tmp_path / "reference",
        tmp_path / "unchanged",
        "--observed-at",
        int(time.time()),
        "--max-delay-seconds",
        1369,
        "--max-positive-repeats",
        0,
    )
    for page in pages:
        assert "No relative regression" in page
        assert case["src"] not in page and case["dst"] not in page
        if empty:
            assert "12 of 12 positive cases missed" in page
            assert page.count("<td>Not measured</td><td>No detections</td>") == 2
            assert "Review the exceeded candidate limits" not in page
        else:
            assert "<td>Repeat alerts</td><td>0</td><td>1</td><td>1 of 12" in page
            assert "Review the exceeded candidate limits" in page


@pytest.mark.parametrize(("case", "age"), [("unchanged", 31), ("incomplete", 0)])
def test_unusable_pair_withholds_limits(tmp_path, examples, monkeypatch, capsys, case, age):
    pages = run(
        tmp_path,
        tmp_path / "report",
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / f"{case}.json",
        "--observed-at",
        int(time.time()) - age * 86400,
        "--max-false-alerts",
        0,
    )
    for page in pages:
        assert "Candidate limits" not in page and "of 12" not in page
        assert "Review the exceeded candidate limits" not in page


@pytest.mark.parametrize(
    "args",
    [
        ["--max-false-alerts", -1],
        ["--max-missed-positives", -1],
        ["--max-positive-repeats", 0, "--max-positive-repeats", 1],
        ["--max-delay-seconds", -1],
    ],
)
def test_invalid_report_limits_write_nothing(tmp_path, examples, monkeypatch, capsys, args):
    out = tmp_path / "review"
    run(
        tmp_path,
        out,
        monkeypatch,
        capsys,
        "--rules",
        examples / "reference.json",
        examples / "unchanged.json",
        *args,
        expected=2,
    )
    assert not out.exists()


def test_report_limits_require_rules(tmp_path, monkeypatch, capsys):
    out = tmp_path / "review"
    run(tmp_path, out, monkeypatch, capsys, "--max-delay-seconds", 0, expected=2)
    assert not out.exists()


def test_latest_review_identifies_recovery_and_keeps_earlier_failure(tmp_path, monkeypatch, capsys):
    from tests.test_evidence_selection import capture

    now = 1800000000
    failed = capture(tmp_path / "first", monkeypatch, now - 29 * 86400, drop=True)
    passed = capture(tmp_path / "next", monkeypatch, now - 1)
    monkeypatch.setattr(time, "time", lambda: now)
    brief, detail = run(
        failed.parent, tmp_path / "review", monkeypatch, capsys, "--also-from", passed.parent
    )
    for page in (brief, detail):
        assert "Latest local requests" in page
        assert "1 passing · 0 failed · 0 stale" in page
        assert "Passed after failure</dt><dd>1</dd>" in page
        assert "1 passed · 1 failed" in page
        assert "Investigate earlier failures" in page
        assert "Refresh due evidence" not in page
        assert "1 earlier · 0 nonstandard" in page
    assert f"{passed.name} · " in detail and f"{failed.name} · " in detail
    assert "Latest after failure" in detail and "Earlier run" in detail
    assert "fail_no_events" in detail and "ingest · tcp" in detail


def test_latest_review_keeps_ties_and_unrelated_requests_separate(tmp_path, monkeypatch, capsys):
    from tests.test_attack_gaps import generate as make
    from tests.test_evidence_selection import capture

    now = 1800000000
    failed = capture(tmp_path, monkeypatch, now - 60, drop=True)
    capture(tmp_path, monkeypatch, now - 60)
    capture(tmp_path, monkeypatch, now - 5, transport="udp")
    capture(tmp_path, monkeypatch, now - 4, transport=None)
    with monkeypatch.context() as ctx:
        ctx.setattr(
            "replicant.core.orchestrator.now_dubai_iso",
            lambda: datetime.fromtimestamp(now - 3, UTC).isoformat(),
        )
        make(tmp_path, transport="tcp", seed=42)
        make(tmp_path, transport="tcp", param_overrides={"logins": 2})
    monkeypatch.setattr(time, "time", lambda: now)
    brief, detail = run(tmp_path, tmp_path / "review", monkeypatch, capsys)
    for page in (brief, detail):
        assert "3 passing · 1 failed · 0 stale" in page
        assert "Passed after failure</dt><dd>0</dd>" in page
        assert "1 earlier · 1 nonstandard" in page
        assert "Investigate the latest failed" in page
    bad_row = detail.split(failed.name)[1].split("</tr>")[0]
    assert "Latest request" in bad_row
    assert "ingest · udp" in detail and "Nonstandard request" in detail


@pytest.mark.parametrize("delta", [0, 1])
def test_latest_review_drift_blocks_older_or_tied_pass(tmp_path, monkeypatch, capsys, delta):
    from tests.test_evidence_selection import capture

    now = 1800000000
    capture(tmp_path, monkeypatch, now - 10)
    stale = capture(tmp_path, monkeypatch, now - 10 + delta)
    (stale / "REPORT.md").write_text("private-value")
    monkeypatch.setattr(time, "time", lambda: now)
    for page in run(tmp_path, tmp_path / "review", monkeypatch, capsys):
        assert "0 passing · 0 failed · 1 stale" in page
        assert "1 passed · 0 failed" in page
        assert "Passed after failure</dt><dd>0</dd>" in page


@pytest.mark.parametrize("problem", ["invalid", "future"])
def test_latest_review_withheld_for_uncertain_comparisons(tmp_path, monkeypatch, capsys, problem):
    from tests.test_evidence_selection import capture

    now = 1800000000
    good = capture(tmp_path, monkeypatch, now - 5, transport=None)
    bad = capture(tmp_path, monkeypatch, now + 1, transport=None)
    if problem == "invalid":
        (bad / "result.json").write_text("{}")
    monkeypatch.setattr(time, "time", lambda: now)
    brief, detail = run(
        tmp_path, tmp_path / "review", monkeypatch, capsys, expected=int(problem == "invalid")
    )
    for page in (brief, detail):
        assert "Latest request summary withheld" in page
        assert "Passed after failure" not in page and "1 passed · 0 failed" in page
    assert good.name in detail and bad.name in detail
    assert "Earlier run" not in detail
