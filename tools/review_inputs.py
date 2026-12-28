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
import hashlib
from pathlib import Path
from typing import Any


class ReviewInputError(ValueError):
    """Safe to show without disclosing a supplied path or value."""


def review_options(cli: argparse.ArgumentParser) -> argparse.Namespace:
    cli.add_argument(
        "--expect-sha256",
        action=Once,
        help="Require the SHA-256 digest of the exact reviewed input file",
    )
    args = cli.parse_args()
    if getattr(args, "repeated", False):
        raise ReviewInputError("Supply each review path and digest only once.")
    return args


def read_reviewed(path: Path, expected: str | None) -> tuple[bytes, str]:
    """Check the same bytes the caller will parse, even if a path changes later."""
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected is not None and (not expected.isascii() or expected.lower() != digest):
        raise ReviewInputError("The reviewed input does not match the expected SHA-256 digest.")
    return raw, digest


def evidence_inputs(cli: argparse.ArgumentParser) -> None:
    """Select unpacked local evidence without copying runs into one directory."""
    cli.add_argument("directory", type=Path)
    cli.add_argument(
        "--also-from",
        type=Path,
        action="append",
        default=[],
        metavar="DIRECTORY",
        help="Include another directory of unpacked runs. Repeat for more directories.",
    )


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
    from tools.coverage_snapshot import expires_at

    if stamp is None:
        return dict(observed_at=None, expires_at=None, status="missing")
    if not 0 < stamp <= now:
        return dict(observed_at=stamp, expires_at=None, status="invalid")
    expiry = expires_at(stamp, days)
    return dict(
        observed_at=stamp, expires_at=expiry, status="stale" if now >= expiry else "current"
    )


def observation_window(
    stamps: dict[str, int], now: int, days: int, limit: int | None
) -> dict[str, Any]:
    """Check the earliest expiry and time span of named observations in display order."""
    if not stamps or days < 1 or (limit is not None and limit < 0):
        raise ValueError("use a positive maximum age and a nonnegative skew limit")
    if not all(0 < stamp <= now for stamp in stamps.values()):
        raise ValueError("observation times must be positive and cannot be future")
    inputs = {name: export_age(t, now, days) for name, t in stamps.items()}
    first = min(stamps.values())
    oldest = [v for v in stamps if stamps[v] == first]
    skew = max(stamps.values()) - first
    expiry = inputs[oldest[0]]["expires_at"]
    status = "current"
    if now >= expiry:
        status = "stale"
    elif limit is not None and skew > limit:
        status = "skew_exceeded"
    return dict(
        inputs=inputs,
        as_of=now,
        max_days=days,
        expires_at=expiry,
        expires_first=oldest,
        skew_seconds=skew,
        max_skew_seconds=limit,
        status=status,
    )
