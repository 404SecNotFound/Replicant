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
"""Shared observation times and single-use options for offline evidence reviews."""

from __future__ import annotations

import argparse
from typing import Any

from tools.coverage_snapshot import expires_at


class Once(argparse.Action):
    """Do not let a later policy or path replace an earlier review input."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        seen: set[str] = getattr(namespace, "_seen", set())
        if self.dest in seen:
            namespace.repeated = True
            return
        seen.add(self.dest)
        namespace._seen = seen
        setattr(namespace, self.dest, values)


def export_age(stamp: int | None, now: int, days: int) -> dict[str, Any]:
    if stamp is None:
        return dict(observed_at=None, expires_at=None, status="missing")
    if not 0 < stamp <= now:
        return dict(observed_at=stamp, expires_at=None, status="invalid")
    expiry = expires_at(stamp, days)
    return dict(
        observed_at=stamp, expires_at=expiry, status="stale" if now >= expiry else "current"
    )
