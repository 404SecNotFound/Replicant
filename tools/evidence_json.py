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
"""Read private JSON without discarding conflicting observations or echoing input."""

from __future__ import annotations

import json
from typing import Any


class DuplicateKey(ValueError):
    """A repeated JSON key makes evidence ambiguous even when the values agree."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise DuplicateKey("duplicate JSON key in evidence")
    return fields


def load_evidence(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
    except DuplicateKey:
        raise
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid JSON evidence") from exc
    if not isinstance(data, dict):
        raise ValueError("expected a JSON evidence object")
    return data
