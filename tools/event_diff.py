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
"""Compare normalized event rows, preserving their multiplicity."""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Iterable
from typing import Any, TypeVar

Row = TypeVar("Row", bound=Hashable)


def mapping_diff(expected: list[Row], observed: list[Row], fields: Iterable[str]) -> dict[str, Any]:
    """Compare complete rows first. Per-field counts cannot prove row associations."""
    planned, parsed = Counter(expected), Counter(observed)

    differences = {}
    for name in fields:
        wanted = Counter(getattr(row, name) for row in expected)
        actual = Counter(getattr(row, name) for row in observed)
        if wanted != actual:
            differences[name] = {
                "missing": (wanted - actual).total(),
                "unexpected": (actual - wanted).total(),
            }
    # An unknown row is unexpected on its first occurrence. Only later copies
    # are duplicates. Respect legitimately repeated rows in the plan.
    duplicates = sum(max(0, n - max(1, planned[row])) for row, n in parsed.items())
    return dict(
        exact_rows=(planned & parsed).total(),
        missing=(planned - parsed).total(),
        unexpected=(parsed - planned).total(),
        duplicate_excess=duplicates,
        field_differences=differences,
    )
