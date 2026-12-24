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
"""Calculate minimum REP-001 observation bounds from one local manifest and scope."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, get_args

from replicant.transport.syslog import HeaderTimezone, SyslogFormat
from tools.evidence_json import load_evidence
from tools.rep001_pilot import Control, Manifest, Scope, prepare_run


def plan_window(directory: Path, control: Control, now: int) -> dict[str, Any]:
    """Report timing only. An elapsed allowance cannot prove a completed query."""
    if control not in get_args(Control):
        raise ValueError("unknown control")
    result = dict(control=control, status="inconclusive", detection="not_run")
    try:
        scope = Scope.model_validate(load_evidence((directory / "scope.json").read_bytes()))
        if not scope.clocks_checked or not scope.state_isolated:
            return dict(result, stage="preconditions")
        path = directory / f"{control}.manifest.json"
        manifest = Manifest.model_validate(load_evidence(path.read_bytes()), strict=True)
        if manifest.syslog_format not in get_args(
            SyslogFormat
        ) or manifest.syslog_timezone not in get_args(HeaderTimezone):
            return dict(result, stage="manifest")
        run = prepare_run(control, manifest, scope, now)
    except (OSError, ValueError, OverflowError):
        return dict(result, stage="inputs")
    if isinstance(run, dict):
        return dict(result, stage=run["stage"])
    first, last = run.expected[0].eventtime, run.expected[-1].eventtime
    if not last <= run.ended <= now:
        return dict(result, stage="manifest")

    remaining = max(0, run.deadline - now)
    window: dict[str, Any] = dict(
        result,
        status="waiting" if remaining else "elapsed",
        as_of=now,
        latest_query_start=first,
        last_event=last,
        ended=run.ended,
        earliest_observed_through=run.deadline,
        seconds_remaining=remaining,
    )
    if control == "positive":
        # A later actual observation also moves this lower bound forward.
        window["earliest_negative_start"] = run.deadline + 1
    return window


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("control", choices=get_args(Control))
    args = parser.parse_args()
    result = plan_window(args.directory, args.control, int(time.time()))
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"elapsed": 0, "waiting": 1, "inconclusive": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
