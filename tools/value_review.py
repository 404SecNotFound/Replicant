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
"""Check the native types and values of catalog signals across all local CEF renderers."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from ipaddress import ip_address
from typing import Any

from replicant.config.settings import VENDORS, Settings
from replicant.core.models import Catalog, EventRecord, RunRequest, load_catalog
from replicant.core.orchestrator import Orchestrator
from replicant.evidence.pack import plan_digest
from replicant.profiles.base import VendorProfile
from replicant.resources import TECHNIQUE_CATALOG
from replicant.validation.evaluator import _value
from replicant.validation.sources.file import event_epoch, parse_cef_line

# A populated custom slot can have a completely different meaning in another template.
_LABELS = {
    ("paloalto", "externalId"): "SessionID",
    ("paloalto", "FTNTFGTcfgpath"): "Path",
    ("paloalto", "FTNTFGTseverity"): "Severity",
    ("paloalto", "FTNTFGTsrccountry"): "Source Region",
    ("checkpoint", "FTNTFGTattack"): "Protection Name",
    ("checkpoint", "FTNTFGTattackid"): "Protection ID",
    ("checkpoint", "FTNTFGTduration"): "Elapsed",
    ("checkpoint", "FTNTFGTsrccountry"): "Source Region",
}
_VENDORS = {"fortigate": "Fortinet", "paloalto": "Palo Alto Networks", "checkpoint": "Check Point"}
_UNSIGNED = {"externalId", "in", "out", "cnt", "FTNTFGTattackid", "FTNTFGTduration"}
_MAXIMUM = {"dpt": 65535, "FTNTFGTxid": 65535, "proto": 255}
_PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}
_SEVERITY = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Very-High"}


def _matches(
    profile: VendorProfile,
    event: EventRecord,
    logical: str,
    native: str,
    expected: int | str,
    record: dict[str, str],
) -> bool:
    """Reject invalid representations before comparing the semantic value."""
    value = record[native]
    label = _LABELS.get((profile.name, logical))
    if label and record.get(native + "Label") != label:
        raise ValueError("unexpected native field label")
    if logical == "rt":
        if record["device_vendor"] != _VENDORS[profile.name]:
            raise ValueError("wrong timestamp source")
        return event_epoch(record) == expected
    if logical == "act":
        return (
            value
            == profile.detection_metadata(event.log_type, event.subtype, "", event.action).action
        )
    if logical == "FTNTFGTseverity" and profile.name == "checkpoint":
        return value == _SEVERITY[str(expected)]
    if logical in {"src", "dst", "FTNTFGTtunnelip"}:
        return ip_address(value) == ip_address(str(expected))
    if logical == "proto" and profile.name == "paloalto":
        if value in _PROTOCOLS:
            return _PROTOCOLS[value] == expected
        if expected in _PROTOCOLS.values():
            raise ValueError("expected protocol name")
    if logical in _UNSIGNED or logical in _MAXIMUM:
        if not value.isascii() or not value.isdecimal():
            raise ValueError("expected unsigned decimal")
        number = int(value)
        if logical in _MAXIMUM and number > _MAXIMUM[logical]:
            raise ValueError("out of range")
        return number == int(expected)
    return value == expected


@dataclass
class Check:
    native: str | None
    planned: int = 0
    matched: int = 0
    faults: dict[str, int] = field(default_factory=dict)
    first_fault_line: int | None = None

    def observe(
        self,
        profile: VendorProfile,
        event: EventRecord,
        logical: str,
        record: dict[str, str],
        line: int,
    ) -> None:
        expected = _value(event, logical)
        if expected is None:
            return
        self.planned += 1
        if self.native is None:
            return
        fault = "missing"
        if record.get(self.native, "").strip():
            try:
                if _matches(profile, event, logical, self.native, expected, record):
                    self.matched += 1
                    return
                fault = "changed"
            except ValueError:
                fault = "invalid"
        self.faults[fault] = self.faults.get(fault, 0) + 1
        if self.first_fault_line is None:
            self.first_fault_line = line

    def status(self) -> str:
        if not self.planned:
            return "not_applicable"
        if self.native is None:
            return "unmapped"
        return "failed" if self.faults else "matched"


def _measure(
    orch: Orchestrator, events: list[EventRecord], keys: list[str], strict: bool
) -> dict[str, Any]:
    families: dict[str, dict[str, Check]] = {}
    for line, event in enumerate(events, 1):
        family = f"{event.log_type}:{event.subtype}"
        if family not in families:
            families[family] = {
                key: Check(
                    orch.profile.detection_field_name(
                        key, log_type=event.log_type, subtype=event.subtype
                    )
                )
                for key in keys
            }
        record = parse_cef_line(orch.render_line(event))
        for key, check in families[family].items():
            check.observe(orch.profile, event, key, record, line)
    fields = {
        f"{family}/{key}": dict(asdict(check), status=check.status())
        for family, checks in families.items()
        for key, check in checks.items()
    }
    states = {row["status"] for row in fields.values()}
    blocked = "failed" in states or "matched" not in states or (strict and "unmapped" in states)
    return dict(fields=fields, verdict="blocked" if blocked else "pass")


def review(args: argparse.Namespace) -> dict[str, Any]:
    return review_preset(
        load_catalog(TECHNIQUE_CATALOG),
        args.technique,
        seed=args.seed,
        intensity=args.intensity,
        require_all=args.require_all,
    )


def review_preset(
    catalog: Catalog, technique_id: str, *, seed: int, intensity: str, require_all: bool
) -> dict[str, Any]:
    """Compare all profiles against one complete plan from the supplied catalog."""
    technique = catalog.by_id(technique_id)
    keys = sorted(set(technique.cef_fields_held + technique.cef_fields_varied))
    request = RunRequest(
        technique_id=technique.id,
        seed=seed,
        intensity=intensity,
        controls="both",
        no_send=True,
    )
    plan = Orchestrator(catalog, Settings()).build_plan(request)
    events = plan.events
    if (
        plan.truncated
        or not keys
        or not events
        or {(e.log_type, e.subtype) for e in events} != set(technique.logical_families())
        or any(
            not any(e.control == "positive" and _value(e, key) is not None for e in events)
            for key in keys
        )
    ):
        raise ValueError("incomplete plan")
    profiles = {
        vendor: _measure(Orchestrator(catalog, Settings(vendor=vendor)), events, keys, require_all)
        for vendor in VENDORS
    }
    return dict(
        schema="replicant-value-review-1",
        scope="Synthetic catalog signal values only",
        technique=technique.id,
        seed=seed,
        intensity=intensity,
        events=len(events),
        plan_sha256=plan_digest(events),
        require_all=require_all,
        transferability=technique.transferability,
        limitation=technique.transferability_note,
        profiles=profiles,
        verdict="blocked" if any(p["verdict"] == "blocked" for p in profiles.values()) else "pass",
    )


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("technique")
    cli.add_argument("--intensity", choices=("low", "medium", "high"), default="low")
    cli.add_argument("--seed", type=int, default=1337)
    cli.add_argument(
        "--require-all", action="store_true", help="Block on unmapped planned signals too"
    )
    try:
        data = review(cli.parse_args())
    except (KeyError, ValueError, OverflowError, OSError):
        data = dict(verdict="inconclusive", reason="Check the preset, plan and CEF rendering.")
    print(json.dumps(dict(data, delivery="not_run", detection="not_run"), indent=2))
    return {"pass": 0, "blocked": 1, "inconclusive": 2}[data["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
