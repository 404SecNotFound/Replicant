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
"""Inventory private REP-001 inputs without scoring a rule or printing evidence values."""

from __future__ import annotations

import argparse
import json
import stat
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from tools.evidence_json import load_evidence
from tools.rep001_pilot import Export, Manifest, Scope, _manifest_issues
from tools.review_inputs import Once

T = TypeVar("T", bound=BaseModel)


def _read(path: Path, model: type[T], *, inspect: bool = True) -> tuple[str, T | None]:
    """When scope is unresolved, only check for the expected files."""
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return "unreadable", None
        if not inspect:
            return "unchecked", None
        record = model.model_validate(load_evidence(path.read_bytes()), strict=True)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "unreadable", None
    except (ValueError, OverflowError, RecursionError):
        return "invalid", None
    return "ready", record


def _scope(path: Path) -> tuple[str, Scope | None]:
    status, scope = _read(path, Scope)
    if scope and not (scope.clocks_checked and scope.state_isolated):
        return "incomplete", scope
    return status, scope


def inventory(directory: Path, current_scope: Path | None = None) -> dict[str, Any]:
    """List every expected input. Leave replay, receipt, timing and alerts to the pilot review."""
    files: dict[str, str] = {}
    original = directory / "scope.json"
    files["scope.json"], scope = _scope(original)
    if current_scope is not None:
        status, approved = _scope(current_scope)
        if scope and approved:
            try:
                if current_scope.samefile(original):
                    status = "same_file"
                elif approved != scope:
                    status = "mismatch"
            except OSError:
                status = "unreadable"
        files["current_scope"] = status

    inspect = all(status == "ready" for status in files.values())
    for control in ("positive", "negative"):
        manifest_name = f"{control}.manifest.json"
        status, manifest = _read(directory / manifest_name, Manifest, inspect=inspect)
        if manifest:
            if manifest.controls != control:
                status = "mismatch"
            elif _manifest_issues(manifest):
                status = "incomplete"
        files[manifest_name] = status
        name = f"{control}.json"
        status, export = _read(directory / name, Export, inspect=inspect)
        if export:
            if not export.complete:
                status = "incomplete"
            elif scope and export.revision != scope.revision:
                status = "mismatch"
            elif manifest and manifest.controls == control and export.run_id != manifest.run_id:
                status = "mismatch"
        files[name] = status

    outstanding = [key for key, value in files.items() if value != "ready"]
    return dict(
        status="inconclusive" if outstanding else "ready_for_review",
        detection="not_run",
        delivery="not_run",
        files=files,
        ready=len(files) - len(outstanding),
        outstanding=outstanding,
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("directory", type=Path)
    cli.add_argument(
        "--current-scope",
        type=Path,
        action=Once,
        help="Check a separate current scope before opening control records",
    )
    args = cli.parse_args()
    if getattr(args, "repeated", False):
        report = dict(
            status="inconclusive", stage="options", delivery="not_run", detection="not_run"
        )
    else:
        report = inventory(args.directory, args.current_scope)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "ready_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())
