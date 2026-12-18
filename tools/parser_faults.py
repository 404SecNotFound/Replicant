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
"""Compare line and field faults for both technique and scenario parsers."""

from typing import Any

Faults = dict[tuple[int, str], str]


def compare_faults(before: Faults, after: Faults) -> dict[str, list[dict[str, Any]]]:
    """Compare the same pivot at the same source line, never aggregate counts."""
    changes: dict[str, list[dict[str, Any]]] = {
        "newly_broken": [],
        "recovered": [],
        "persistent": [],
        "unassessed": [],
    }

    def state(faults: Faults, line: int, field: str) -> str:
        if field != "row" and (line, "row") in faults:
            return "unassessed"
        return faults.get((line, field), "pass")

    for line, field in sorted(before.keys() | after.keys()):
        old, new = state(before, line, field), state(after, line, field)
        if "unassessed" in (old, new):
            group = "unassessed"
        elif old == "pass":
            group = "newly_broken"
        elif new == "pass":
            group = "recovered"
        else:
            group = "persistent"
        changes[group].append(dict(line=line, field=field, before=old, after=new))
    return changes
