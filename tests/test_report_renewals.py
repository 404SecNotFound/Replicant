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
"""Renew only latest passing standard requests within the selected window."""

import time
from datetime import UTC, datetime

import pytest

from tests.test_attack_gaps import generate
from tests.test_evidence_selection import NOW, capture
from tests.test_validation_report import run, utc
from tools.coverage_snapshot import DAY

HEADING = "<h2>Upcoming local renewals</h2>"


def renewals(page):
    assert HEADING in page
    return page.split(HEADING)[1].split("</section>")[0]


@pytest.mark.parametrize(
    "age,days,due", [(23 * DAY, 7, 0), (23 * DAY + 1, 7, 1), (30 * DAY, 0, 0), (30 * DAY, 1, 1)]
)
def test_exact_deadline_and_zero_warning(tmp_path, monkeypatch, capsys, age, days, due):
    pack = capture(tmp_path, monkeypatch, NOW - age, transport=None)
    monkeypatch.setattr(time, "time", lambda: NOW)
    brief, detail = run(tmp_path, tmp_path / "report", monkeypatch, capsys, "--warn-days", days)
    for page in (brief, detail):
        section = renewals(page)
        assert f"Due within {days} " in section and f"<dd>{due}</dd>" in section
        assert utc(NOW - age + 30 * DAY + 1) in section
    assert "REP-011" not in renewals(brief)
    assert (pack.name in renewals(detail)) == bool(due)


def test_only_latest_pass_per_request_sorted_by_expiry(tmp_path, monkeypatch, capsys):
    start = NOW - 29 * DAY
    old = capture(tmp_path / "first", monkeypatch, start, transport=None)
    plan = capture(tmp_path / "later", monkeypatch, start + 30, transport=None)
    ingest = capture(plan.parent, monkeypatch, start + 10)
    capture(plan.parent, monkeypatch, start + 20, transport="udp")
    capture(plan.parent, monkeypatch, start + 20, transport="udp", drop=True)
    with monkeypatch.context() as ctx:
        ctx.setattr(
            "replicant.core.orchestrator.now_dubai_iso",
            lambda: datetime.fromtimestamp(start + 2, UTC).isoformat(),
        )
        generate(plan.parent, param_overrides={"logins": 2})
    monkeypatch.setattr(time, "time", lambda: NOW)
    brief, detail = run(
        old.parent, tmp_path / "report", monkeypatch, capsys, "--also-from", plan.parent
    )
    for page in (brief, detail):
        section = renewals(page)
        assert "Due within 7 days</dt><dd>2</dd>" in section
        assert utc(start + 10 + 30 * DAY + 1) in section
        assert utc(start + 30 * DAY + 1) not in section
        assert "Investigate the latest failed" in page
    section = renewals(detail)
    assert section.index(ingest.name) < section.index(plan.name)
    assert "low · 1337 · ingest · tcp" in section and "low · 1337 · plan" in section
    assert old.name not in section and "udp" not in section and old.name in detail


@pytest.mark.parametrize("problem", ["expired", "changed", "future", "invalid"])
def test_no_reuse_of_uncertain_or_superseded_pass(tmp_path, monkeypatch, capsys, problem):
    capture(
        tmp_path,
        monkeypatch,
        NOW - 30 * DAY - 2 if problem == "expired" else NOW - 29 * DAY,
        transport=None,
    )
    at = {"expired": NOW - 30 * DAY - 1, "future": NOW + 1}.get(problem, NOW)
    pack = capture(tmp_path, monkeypatch, at, transport=None)
    if problem == "changed":
        (pack / "REPORT.md").write_text("private-value")
    if problem == "invalid":
        (pack / "result.json").write_text("{}")
    monkeypatch.setattr(time, "time", lambda: NOW)
    pages = run(
        tmp_path, tmp_path / "report", monkeypatch, capsys, expected=int(problem == "invalid")
    )
    for page in pages:
        section = renewals(page)
        expected = (
            "Renewals withheld"
            if problem in ("invalid", "future")
            else "No current passing standard requests"
        )
        assert expected in section and "RUN-" not in section and "UTC" not in section
