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
"""Evaluate the two DNS draft conditions on verified, normalized parser rows."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from replicant.scenario.engine import ScenarioPlan

if TYPE_CHECKING:
    from tools.parser_check import Row


@dataclass(frozen=True)
class Options:
    min_nx_ratio: float | None = None
    history_seconds: int | None = None

    def validate(self, technique: str) -> None:
        if technique == "REP-016" and self.history_seconds is None:
            if self.min_nx_ratio is None or 0 <= self.min_nx_ratio <= 1:
                return
        if technique == "REP-020" and self.min_nx_ratio is None:
            if self.history_seconds is None or self.history_seconds > 0:
                return
        raise ValueError("invalid DNS review scope")


def _time(row: Row) -> int:
    value = row.fields["eventtime"]
    if not isinstance(value, int):
        raise ValueError("missing event time")
    return value


def _fqdn(row: Row) -> str:
    return str(row.fields["qname"]).lower().removesuffix(".")


def _entropy(label: str) -> float:
    shares = (count / len(label) for count in Counter(label).values())
    return -math.fsum(p * math.log2(p) for p in shares)


def _window(rows: list[Row], ratio: float) -> dict[str, Any]:
    failed = [row for row in rows if row.fields["rcode"] == "NXDOMAIN"]
    # Both synthetic populations put their varying label before a fixed suffix.
    # This extraction is specific to the fixture, not a public suffix algorithm.
    labels = {_fqdn(row).split(".", 1)[0] for row in failed}
    share = len(failed) / len(rows)
    entropy = math.fsum(_entropy(label) for label in labels) / len(labels) if labels else None
    return dict(
        responses=len(rows),
        nxdomain=len(failed),
        distinct_failed_labels=len(labels),
        nx_ratio=share,
        mean_entropy=entropy,
        matched=len(labels) >= 50 and share >= ratio and entropy is not None and entropy >= 2.8,
    )


def _cluster(plan: ScenarioPlan, rows: list[Row], ratio: float) -> dict[str, Any]:
    if len({r.fields["src"] for r in rows}) != 1 or any(
        r.fields["rcode"] not in ("NOERROR", "NXDOMAIN")
        or not plan.anchor_epoch <= _time(r) < plan.anchor_epoch + 3600
        for r in rows
    ):
        raise ValueError("unexpected response population")
    # The answer key only partitions the two counterfactual inputs. The mixed
    # calculation and each threshold decision see normalized fields alone.
    positive: list[Row] = []
    benign: list[Row] = []
    for r in rows:
        (positive if plan.events[r.line - 1].control == "positive" else benign).append(r)
    if len(positive) != len(benign) or not positive:
        raise ValueError("missing matched populations")
    windows = dict(
        positive=_window(positive, ratio), benign=_window(benign, ratio), mixed=_window(rows, ratio)
    )
    missed = [k for k in ("positive", "mixed") if not windows[k]["matched"]]
    false_match = windows["benign"]["matched"]
    return dict(
        condition="nxdomain_cluster",
        window_seconds=3600,
        min_nx_ratio=ratio,
        min_failed_labels=50,
        min_mean_entropy=2.8,
        windows=windows,
        missed=missed,
        benign_match=false_match,
        verdict="fail" if missed or false_match else "pass",
    )


def _first_contact(plan: ScenarioPlan, rows: list[Row], seconds: int) -> dict[str, Any]:
    end = plan.anchor_epoch + int(plan.effective_params["window_min"]) * 60
    start = end - 300
    learned: dict[str, int] = {}
    by_source: set[tuple[str, str]] = set()
    current: dict[str, list[Row]] = defaultdict(list)
    pairs: dict[tuple[str, int], list[str]] = defaultdict(list)
    for row in rows:
        name = _fqdn(row)
        at = _time(row)
        source = str(row.fields["src"])
        if plan.anchor_epoch <= at < start - 300:
            learned[name] = at
            by_source.add((source, name))
        elif start <= at < end:
            current[name].append(row)
            pairs[source, at].append(name)
        else:
            raise ValueError("row outside learning and evaluation windows")

    # Use the complete primer for the expected answer even when evaluating
    # a shorter lookback. Never learn from the interval being scored.
    expected = current.keys() - learned.keys()
    n = int(plan.effective_params["novel_domains"])
    if (
        len(learned) != plan.effective_params["baseline_domains"]
        or len(expected) != n
        or len(pairs) != n
        or any(len(pair) != 2 or sum(q in learned for q in pair) != 1 for pair in pairs.values())
    ):
        raise ValueError("incomplete history or unmatched evaluation pairs")
    retained = {q for q, at in learned.items() if at >= start - seconds}
    contacts = {
        q
        for q, events in current.items()
        if q not in retained and len({r.fields["src"] for r in events}) <= 2
    }
    false = contacts - expected
    missed = expected - contacts
    return dict(
        condition="first_contact",
        history_seconds=seconds,
        evaluation_start=start,
        evaluation_end_exclusive=end,
        max_hosts=2,
        history_names=len(learned),
        retained_names=len(retained),
        new_names=len(expected),
        known_queries=sum(len(current[q]) for q in current.keys() & learned.keys()),
        known_queries_from_other_hosts=sum(
            (str(r.fields["src"]), q) not in by_source
            for q in current.keys() & learned.keys()
            for r in current[q]
        ),
        contacts=len(contacts),
        false_contacts=len(false),
        missed=len(missed),
        first_false_line=min((r.line for q in false for r in current[q]), default=None),
        verdict="fail" if false or missed else "pass",
    )


def evaluate(plan: ScenarioPlan, rows: list[Row], options: Options) -> dict[str, Any]:
    """Call only after every field and original line has passed parser comparison."""
    options.validate(plan.technique_id)
    if plan.technique_id == "REP-016":
        ratio = 0.25 if options.min_nx_ratio is None else options.min_nx_ratio
        return _cluster(plan, rows, ratio)
    return _first_contact(plan, rows, options.history_seconds or 30 * 86400)
