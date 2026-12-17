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
"""Compare session membership by verified source line without disclosing identifiers."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

from replicant.core.models import EventRecord

if TYPE_CHECKING:
    from tools.parser_check import Row


def evaluate(events: list[EventRecord], rows: list[Row]) -> dict[str, Any]:
    """Check both directions of the mapping, including nonadjacent observations."""
    expected = Counter(event.session_id for event in events)
    if None in expected or len(expected) < 2:
        raise ValueError("incomplete reference sessions")
    repeated = sum(n > 1 for n in expected.values())
    ordered = sorted(rows, key=lambda r: r.line)
    missing = []
    types = set()
    for row in ordered:
        value = row.fields.get("session_id")
        if value is None or (isinstance(value, str) and not value.strip()):
            missing.append(row.line)
        else:
            types.add(type(value))
    result: dict[str, Any] = dict(
        planned_sessions=len(expected),
        repeated_sessions=repeated,
        missing_ids=len(missing),
        first_missing_line=missing[0] if missing else None,
        continuity="unassessed" if repeated else "not_exercised",
        separation="unassessed",
    )
    if missing or len(types) != 1:
        reason = "missing_ids" if missing else "inconsistent_id_types"
        return dict(result, verdict="fail", reason=reason)

    # Session labels may change. Both mappings must still be functions.
    forward: dict[int, tuple[int | str, int]] = {}
    reverse: dict[int | str, tuple[int, int]] = {}
    split = set()
    merged = set()
    first_split = first_merge = None
    for row in ordered:
        planned = events[row.line - 1].session_id
        observed = row.fields["session_id"]
        if planned is None or observed is None:
            raise ValueError("incomplete session")
        prior_id, first = forward.setdefault(planned, (observed, row.line))
        if prior_id != observed:
            split.add(planned)
            first_split = first_split or [first, row.line]
        prior_session, first = reverse.setdefault(observed, (planned, row.line))
        if prior_session != planned:
            merged.add(observed)
            first_merge = first_merge or [first, row.line]
    result.update(
        observed_groups=len(reverse),
        split_sessions=len(split),
        merged_groups=len(merged),
        first_split_lines=first_split,
        first_merge_lines=first_merge,
        separation="fail" if merged else "pass",
        verdict="fail" if split or merged else "pass",
    )
    if repeated:
        result["continuity"] = "fail" if split else "pass"
    return result


def compare(events: list[EventRecord], baseline: list[Row], candidate: list[Row]) -> dict[str, Any]:
    """Count changed line pairs after both network and ID checks, without enumerating pairs."""
    before = {row.line: row.fields["session_id"] for row in baseline}
    after = {row.line: row.fields["session_id"] for row in candidate}
    # Each pattern says whether the two lines share a label in the plan,
    # baseline and candidate respectively. Ignore pairs correct in both.
    patterns = {
        (True, True, False): ("split", "newly_broken"),
        (True, False, True): ("split", "recovered"),
        (True, False, False): ("split", "persistent"),
        (False, False, True): ("merge", "newly_broken"),
        (False, True, False): ("merge", "recovered"),
        (False, True, True): ("merge", "persistent"),
    }
    result: dict[str, Any] = {"split": {}, "merge": {}}
    for kind, change in patterns.values():
        result[kind][change] = dict(pairs=0, first_lines=None)

    # Count earlier rows sharing each intersection of the three partitions.
    # For example, new splits share plan and baseline but not all three.
    counts: Counter[tuple[Any, ...]] = Counter()
    for line, event in enumerate(events, 1):
        p, b, c = event.session_id, before[line], after[line]
        keys = (
            ("p", p),
            ("b", b),
            ("c", c),
            ("pb", p, b),
            ("pc", p, c),
            ("bc", b, c),
            ("all", p, b, c),
        )
        plan, old, new, pb, pc, bc, all_three = (counts[k] for k in keys)
        increments = {
            (True, True, False): pb - all_three,
            (True, False, True): pc - all_three,
            (True, False, False): plan - pb - pc + all_three,
            (False, False, True): new - pc - bc + all_three,
            (False, True, False): old - pb - bc + all_three,
            (False, True, True): bc - all_three,
        }
        for pattern, increment in increments.items():
            if not increment:
                continue
            kind, change = patterns[pattern]
            bucket = result[kind][change]
            bucket["pairs"] += increment
            # At most six scans over earlier rows, one per nonempty bucket.
            if bucket["first_lines"] is None:
                first = next(
                    i
                    for i in range(1, line)
                    if (events[i - 1].session_id == p, before[i] == b, after[i] == c) == pattern
                )
                bucket["first_lines"] = [first, line]
        counts.update(keys)
    return result
