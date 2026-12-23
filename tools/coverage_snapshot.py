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
"""Create a read-only, vendor-specific evidence snapshot for the Coverage board."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
import time
from collections.abc import Sequence
from datetime import datetime
from importlib import import_module
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from replicant.cef import serializer
from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, RunManifest, load_catalog, load_scenario_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.replay import read_recipe, replay_with_plan
from replicant.resources import SCENARIO_CATALOG, TECHNIQUE_CATALOG
from replicant.scenario import engine
from replicant.scenario.composer import ComposedPlan, compose
from replicant.validation.sources import file as parser
from replicant.validation.verdict import ValidationResult
from tools.evidence_json import load_evidence
from tools.plan_evidence import verify_plan
from tools.review_inputs import Once, evidence_inputs

DAY = 86400
RUN = re.compile(r"RUN-\d{8}T\d{6}Z-[a-f0-9]{6}")


def expires_at(ended: int, days: int) -> int:
    """First stale Unix second, after the inclusive final second of the age limit."""
    return ended + days * DAY + 1


def latest_run(rows: list[dict[str, Any]], *dimensions: str) -> dict[str, Any]:
    """Choose by completion second, then verified failure, drift and finally pass."""

    def rank(row: dict[str, Any]) -> tuple[int, int, str]:
        if row["stale"]:
            priority = 1
        else:
            priority = 2 if any(row[key] != "pass" for key in dimensions) else 0
        return row["ended"], priority, row["run"]

    return max(rows, key=rank)


def joins(plan: ComposedPlan) -> dict[str, bool]:
    """Test the two address joins independently, including stage ordering."""
    vpn, chain, shares = plan.stages
    return {
        "vpn_to_path": bool(
            not vpn.truncated
            and not chain.truncated
            and vpn.end_epoch
            and chain.start_epoch
            and vpn.end_epoch < chain.start_epoch
            and chain.path
            and vpn.top_tunnelip == chain.path[0]
        ),
        "path_to_shares": bool(
            not chain.truncated
            and not shares.truncated
            and chain.end_epoch
            and shares.start_epoch
            and chain.end_epoch < shares.start_epoch
            and chain.path
            and chain.path[-1] == shares.top_src
            and shares.top_src_count == shares.event_count > 0
        ),
    }


def _pilot_key(orch: Orchestrator) -> str:
    digest = hashlib.sha256()
    for model in (orch.catalog.by_id("REP-001"), orch.validation_contract("REP-001")):
        digest.update(json.dumps(model.model_dump(mode="json"), sort_keys=True).encode())
    for module in (engine, serializer, parser, sys.modules[type(orch.profile).__module__]):
        if not module.__file__:
            raise ValueError("cannot identify pilot inputs")
        digest.update(Path(module.__file__).read_bytes())
    return digest.hexdigest()


def _local_target(manifest: RunManifest) -> bool:
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})/(udp|tcp)", manifest.target)
    return match is not None and int(match[1]) <= 65535 and match[2] == manifest.transport


def _consistent_sends(manifest: RunManifest) -> bool:
    """Check completed emitter counters independently of the receiver verdict."""
    stats = manifest.send_stats
    required = {"sends", "bytes", "errors", "oversize", "reconnects", "resent"}
    if not stats or not required.issubset(stats) or any(stats[k] < 0 for k in required):
        return False
    sends = stats["sends"]
    if sends != manifest.event_count or stats["bytes"] < sends:
        return False
    if not sends and stats["bytes"]:
        return False
    if manifest.transport == "udp":
        # Oversized datagrams may still arrive. UDP has no reconnect path.
        return (
            stats["oversize"] <= sends
            and stats["errors"] == stats["reconnects"] == stats["resent"] == 0
        )
    # A successful TCP retry counts one send, one reconnect and one resend.
    # Earlier failed attempts still contribute to the error count.
    return (
        stats["oversize"] == 0
        and stats["reconnects"] == stats["resent"] <= sends
        and stats["errors"] >= stats["resent"]
        and bool(stats["errors"]) == bool(stats["resent"])
    )


def _check_result(
    manifest: RunManifest, result: ValidationResult, plan: engine.ScenarioPlan, orch: Orchestrator
) -> None:
    """Check current pack claims against the run and its individual measurements."""
    if (
        manifest.error is not None
        or manifest.planned_event_count != manifest.event_count
        or result.expected_events != manifest.event_count
        or result.observed_events < 0
    ):
        raise ValueError("inconsistent validation measurements")

    plan_verdict = verify_plan(orch, plan, manifest, result)
    receipt = {c.id: c.status for c in result.checks if c.id.startswith("ingest-")}
    if len(receipt) != sum(c.id.startswith("ingest-") for c in result.checks):
        raise ValueError("duplicate receipt checks")
    counts_match = result.observed_events == result.expected_events
    delivery = "not_run"
    if result.tier == "plan":
        if (
            receipt
            or not counts_match
            or manifest.send_stats is not None
            or manifest.transport != "none"
            or manifest.target != "dry-run"
        ):
            raise ValueError("inconsistent plan evidence")
    else:
        if (
            not _local_target(manifest)
            or not _consistent_sends(manifest)
            or receipt.keys() != {"ingest-count", "ingest-payloads", "ingest-fields"}
            or "not_run" in receipt.values()
            or (receipt["ingest-count"] == "pass") != counts_match
        ):
            raise ValueError("inconsistent loopback evidence")
        delivery = "fail_no_events" if "fail" in receipt.values() else "pass"

    # A plan failure takes precedence, even when delivery independently failed.
    verdict = delivery if plan_verdict == "pass" and result.tier == "ingest" else plan_verdict
    if result.dimensions.get("delivery") != delivery or result.verdict != verdict:
        raise ValueError("verdict disagrees with checks")


def _run(
    pack: Path,
    catalog: Catalog,
    vendor: str,
    now: int,
    days: int,
    *,
    details: bool = False,
    recheck_since: int | None = None,
) -> dict[str, Any] | None:
    if pack.is_symlink() or any(p.is_symlink() for p in pack.iterdir()):
        raise ValueError("linked evidence")
    result = ValidationResult.model_validate(load_evidence((pack / "result.json").read_bytes()))
    manifest = RunManifest.model_validate(load_evidence((pack / "manifest.json").read_bytes()))
    recipe = read_recipe(pack / "replay.json")
    if not (
        manifest.run_id == result.run_id == pack.name
        and manifest.technique_id == result.technique_id == recipe.technique_id
        and manifest.vendor == recipe.vendor
        and manifest.seed == result.seed == recipe.seed
        and manifest.intensity == result.intensity == recipe.intensity
        and manifest.ended_at
        and not manifest.partial
        and manifest.status == "done"
        and result.tier in ("plan", "ingest")
    ):
        raise ValueError("inconsistent evidence identity")
    if manifest.vendor != vendor:
        return None
    date = datetime.fromisoformat(manifest.ended_at)
    if date.utcoffset() is None:
        raise ValueError("ambiguous completion time")
    ended = int(date.timestamp())
    if ended <= 0:
        raise ValueError("invalid completion time")
    reasons: list[str] = []
    artifacts: list[str] = []
    components: list[str] = []
    if ended > now or now >= expires_at(ended, days):
        reasons.append("age")
    if recipe.schema_version != "1.1":
        reasons.append("unverifiable recipe")
    else:
        settings = Settings(vendor=vendor)
        replay, plan = replay_with_plan(pack, catalog, settings)
        if replay.warning:
            reasons.append("version")
        if not replay.matches:
            reasons.append("plan")
        if replay.artifacts_match is not True:
            reasons.append("artifacts")
            artifacts = replay.changed_artifacts
        if replay.changed_components != []:
            reasons.append("components")
            components = replay.changed_components or []
        # Old evaluators may use different checks. Retain their stale history.
        # A history can expose verdicts from age-only packs, including the
        # final valid second just before an expiry at the window boundary.
        if not reasons or (
            reasons == ["age"]
            and recheck_since is not None
            and ended <= now
            and expires_at(ended, days) >= recheck_since
        ):
            started = datetime.fromisoformat(manifest.started_at)
            if started.utcoffset() is None or started > date:
                raise ValueError("invalid run interval")
            _check_result(manifest, result, plan, Orchestrator(catalog, settings))
    row: dict[str, Any] = dict(
        technique=manifest.technique_id,
        run=pack.name,
        ended=ended,
        seed=manifest.seed,
        intensity=manifest.intensity,
        tier=result.tier,
        stale=reasons,
        generated=result.dimensions.get("plan", "not_run"),
        received=(
            result.dimensions.get("delivery", "not_run") if result.tier == "ingest" else "not_run"
        ),
    )

    if details:
        # Only standard validation requests can be repeated by the installed CLI.
        reason = None
        settings = Settings(vendor=vendor)
        if ended > now:
            reason = "check completion clock"
        elif recipe.schema_version != "1.1" or {"manifest.json", "result.json"}.intersection(
            artifacts
        ):
            reason = "cannot verify request identity"
        elif (
            recipe.controls != "both"
            or recipe.duration is not None
            or recipe.param_overrides
            or recipe.anchor_epoch != settings.anchor_epoch
            or (
                result.tier == "plan"
                and (
                    manifest.transport != "none"
                    or manifest.target != "dry-run"
                    or not manifest.marker_attestation.startswith("not applied")
                )
            )
            or (
                result.tier == "ingest"
                and (
                    not _local_target(manifest)
                    or manifest.syslog_format != settings.syslog_format
                    or manifest.syslog_timezone != settings.syslog_timezone
                    or not manifest.marker_attestation.startswith("applied:")
                )
            )
        ):
            reason = "nonstandard validation settings"
        row.update(
            transport=manifest.transport, artifacts=artifacts, components=components, reason=reason
        )
    return row


def pilot_status(
    result: dict[str, Any],
    current: dict[str, Any],
    key: str,
    baseline: dict[str, Any],
    now: int,
    days: int,
) -> dict[str, Any]:
    """The two pilot runs are distinct from any full-preset loopback runs."""
    stale = {"parsed": "stale", "alerted": "stale"}
    inconclusive = {"parsed": "inconclusive", "alerted": "inconclusive"}
    if not result.get("revision"):
        return inconclusive
    if result["revision"] != current.get("revision") or result.get("owner") != current.get("owner"):
        return dict(stale, reason="scope")
    if baseline.get("pilot_key") != key:
        return dict(stale, reason="components")
    sides = [result.get(k, {}) for k in ("positive", "negative")]
    if not all(s.get("stage") == "rule" for s in sides):
        return inconclusive

    # A new query or a baseline captured after the runs cannot date the evidence.
    as_of = baseline.get("as_of")
    if (
        baseline.get("schema") != "replicant-coverage-1"
        or baseline.get("vendor") != "fortigate"
        or type(as_of) is not int
        or not 0 < as_of <= min(s["started"] for s in sides)
    ):
        return dict(stale, reason="baseline")
    ended = min(s["ended"] for s in sides)
    if now >= expires_at(ended, days):
        return dict(stale, reason="age")
    return dict(
        ended=ended,
        observed=min(s["observed_through"] for s in sides),
        parsed="pass",
        alerted=result["verdict"],
        owner=result["owner"],
        rule=result["revision"]["rule_id"],
        revision=result["revision"]["rule_revision"],
        parser=result["revision"]["parser_revision"],
        runs=[s["run_id"] for s in sides],
    )


def _packs(roots: Sequence[Path]) -> list[Path]:
    """Reject ambiguous input before reviewing any run, including across vendors."""
    directories = set()
    packs = {}
    for root in roots:
        info = root.stat()
        identity = info.st_dev, info.st_ino
        if not stat.S_ISDIR(info.st_mode) or identity in directories:
            raise ValueError("provide distinct directories of unpacked evidence")
        directories.add(identity)
        for path in root.iterdir():
            if not RUN.fullmatch(path.name):
                continue
            if path.name in packs:
                raise ValueError("duplicate run ID across evidence directories")
            packs[path.name] = path
    return [packs[key] for key in sorted(packs)]


def inventory(
    root: Path,
    catalog: Catalog,
    vendor: str,
    now: int,
    days: int,
    *,
    details: bool = False,
    recheck_since: int | None = None,
    also_from: Sequence[Path] = (),
) -> tuple[list[dict[str, Any]], list[str]]:
    """Read the same local packs for Coverage and offline refresh planning."""
    if vendor not in VENDORS:
        raise ValueError("unknown vendor")
    if days < 1:
        raise ValueError("provide a directory of unpacked evidence and a positive maximum age")
    records: list[dict[str, Any]] = []
    invalid = []
    for pack in _packs((root, *also_from)):
        try:
            row = _run(
                pack, catalog, vendor, now, days, details=details, recheck_since=recheck_since
            )
            if row:
                records.append(row)
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            invalid.append(pack.name)
    return records, invalid


def snapshot(
    root: Path,
    vendor: str,
    now: int,
    days: int,
    pilot: Path | None = None,
    current_scope: Path | None = None,
    *,
    also_from: Sequence[Path] = (),
    details: bool = False,
    recheck_since: int | None = None,
) -> dict[str, Any]:
    catalog = load_catalog(TECHNIQUE_CATALOG)
    records, invalid = inventory(
        root,
        catalog,
        vendor,
        now,
        days,
        details=details,
        recheck_since=recheck_since,
        also_from=also_from,
    )
    orch = Orchestrator(catalog, Settings(vendor=vendor))
    scenario = load_scenario_catalog(SCENARIO_CATALOG, catalog).by_id("SCEN-005")
    plan = compose(
        scenario,
        catalog.by_id,
        orch.engine,
        1337,
        engine.DEFAULT_ANCHOR_EPOCH,
        orch.entities,
        controls="positive",
    )
    key = _pilot_key(orch)
    lab: dict[str, Any] = {"parsed": "not_run", "alerted": "not_run"}
    if pilot or current_scope:
        if not (pilot and current_scope and vendor == "fortigate"):
            raise ValueError("pilot requires FortiGate, --pilot and --current-scope together")
        recorded_path = pilot / "scope.json"
        if current_scope.samefile(recorded_path):
            raise ValueError("provide a separate, independently approved current scope file")
        checker = import_module("tools.rep001_pilot")
        scope = checker.Scope.model_validate(load_evidence(current_scope.read_bytes())).model_dump()
        recorded = checker.Scope.model_validate(
            load_evidence(recorded_path.read_bytes())
        ).model_dump()
        baseline = load_evidence((pilot / "baseline.json").read_bytes())
        lab = pilot_status(checker.review(pilot, now), scope, key, baseline, now, days)
        if scope != recorded:
            lab = {"parsed": "stale", "alerted": "stale", "reason": "scope"}
    return dict(
        schema="replicant-coverage-1",
        vendor=vendor,
        as_of=now,
        max_days=days,
        pilot_key=key,
        pilot=lab,
        joins=joins(plan),
        invalid=invalid,
        runs=sorted(records, key=lambda r: (r["ended"], r["run"]), reverse=True),
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    evidence_inputs(cli)
    cli.add_argument("--vendor", action=Once, choices=VENDORS, default="fortigate")
    cli.add_argument("--max-days", action=Once, type=int, default=30)
    cli.add_argument("--pilot", action=Once, type=Path)
    cli.add_argument("--current-scope", action=Once, type=Path)
    args = cli.parse_args()
    try:
        if getattr(args, "repeated", False):
            raise ValueError("only --also-from can repeat")
        data = snapshot(
            args.directory,
            args.vendor,
            int(time.time()),
            args.max_days,
            args.pilot,
            args.current_scope,
            also_from=args.also_from,
        )
    except (ValidationError, OSError):
        # Schema and file errors may include private data or paths.
        print(
            "Cannot build coverage snapshot. Check access to evidence and both scope files.",
            file=sys.stderr,
        )
        return 2
    except (ValueError, ImportError, KeyError) as exc:
        print(f"Cannot build coverage snapshot: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(data, indent=2))
    return 1 if data["invalid"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
