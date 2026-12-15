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
"""Evaluate synthetic role assignments separately from detector-visible telemetry."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from itertools import pairwise
from typing import Any

from replicant.core.models import EventRecord
from replicant.entities.model import EntityModel
from replicant.scenario.engine import (
    CFG_ACTION_WEIGHTS,
    CFG_PATH_WEIGHTS,
    SMB_WRITE_IN_BYTES,
    SMB_WRITE_RATIO,
    STAGING_ACK_RATIO,
    STAGING_OUT_BYTES,
    ScenarioPlan,
)
from replicant.validation.verdict import ValidationCheck

Rows = list[EventRecord]
_POOLS = {
    "REP-006": (
        "internal_hosts",
        "internal_targets",
        "sweep_hosts",
        "benign_external",
        "adversary_external",
    ),
    "REP-012": ("internal_hosts", "benign_external", "adversary_external"),
    "REP-023": ("internal_hosts", "benign_external", "adversary_external"),
    "REP-024": ("internal_hosts", "benign_external", "adversary_external"),
    "REP-028": ("internal_hosts", "mgmt_hosts"),
    "REP-052": ("internal_hosts", "server_hosts", "internal_targets"),
    "REP-054": ("internal_hosts", "server_hosts", "internal_targets"),
}


def inventory(tid: str, entities: EntityModel) -> dict[str, list[str]]:
    """Only the relevant synthetic roles participate in evidence freshness."""
    pools = {name: sorted(getattr(entities, name)) for name in _POOLS.get(tid, ())}
    if tid == "REP-024":
        pools["approved_proxy"] = [entities.approved_proxy] if entities.approved_proxy else []
    return pools


def _admin(rows: Rows, p: dict[str, Any]) -> bool:
    login, *changes = rows
    low, high = p["changes"]
    return bool(
        login.duser
        and login.action == "login"
        and login.extra.get("status") == "success"
        and low <= len(changes) <= high
        and all(
            e.subtype == "system"
            and e.src == login.src
            and e.duser == login.duser
            and e.action in dict(CFG_ACTION_WEIGHTS)
            and e.extra.get("cfgpath") in dict(CFG_PATH_WEIGHTS)
            and p["login_lead_s"][0] <= e.eventtime - login.eventtime <= p["window_min"] * 60
            for e in changes
        )
    )


def _shares(rows: Rows, p: dict[str, Any], targets: set[str], fanin: bool) -> bool:
    peers = Counter(e.src if fanin else e.dst for e in rows)
    low, high = p["sources" if fanin else "shares"]
    minimum, maximum = p["sessions_per_source" if fanin else "sessions_per_share"]
    if not (
        low <= len(peers) <= high
        and set(peers) <= targets
        and all(minimum <= n <= maximum for n in peers.values())
    ):
        return False
    if rows[-1].eventtime - rows[0].eventtime > p["window_min"] * 60:
        return False
    for e in rows:
        sent, received = e.out_bytes or 0, e.in_bytes or 0
        if e.action != "accept" or e.proto != 6 or e.dpt != 445 or min(sent, received) <= 0:
            return False
        if fanin:
            if not (
                STAGING_OUT_BYTES[0] <= sent <= STAGING_OUT_BYTES[1]
                and int(sent * STAGING_ACK_RATIO[0]) <= received <= sent * STAGING_ACK_RATIO[1]
            ):
                return False
        elif not (
            SMB_WRITE_IN_BYTES[0] <= received <= SMB_WRITE_IN_BYTES[1]
            and int(received * SMB_WRITE_RATIO[0]) <= sent <= received * SMB_WRITE_RATIO[1]
        ):
            return False
    return True


def _relay(rows: Rows, p: dict[str, Any], pools: dict[str, set[str]]) -> str | None:
    """Match by time, endpoint, direction and volume, without relying on session numbering."""
    incoming = [e for e in rows if e.dpt == 8080]
    outgoing = [e for e in rows if e.dpt == 443]
    if not (
        len(rows) == p["relay_pairs"] * 2
        and len(incoming) == len(outgoing) == p["relay_pairs"]
        and len({e.src for e in incoming}) == p["clients"]
    ):
        return None
    relay = incoming[0].dst
    for a, b in zip(incoming, outgoing, strict=True):
        if not (
            a.dst == b.src == relay
            and a.action == b.action == "accept"
            and a.src in pools["adversary_external"]
            and b.dst in pools["benign_external"]
            and a.extra.get("trandisp") == "dnat"
            and b.extra.get("trandisp") == "snat"
            and 0 <= b.eventtime - a.eventtime <= math.ceil(p["lag_ms"][1] / 1000)
        ):
            return None
        for before, after in ((a.out_bytes, b.out_bytes), (a.in_bytes, b.in_bytes)):
            if (
                not before
                or before < 0
                or not after
                or not int(before * 0.97) <= after <= before * 1.03
            ):
                return None
    return relay


def _callbacks(rows: Rows, p: dict[str, Any], hosts: int, anchor: int) -> bool:
    grouped: dict[str, list[int]] = defaultdict(list)
    interval = p["interval_s"]
    jitter = p["jitter_pct"] / 100
    duration = p["duration_min"] * 60
    for e in rows:
        if not e.src or e.action != "accept" or not 0 <= e.eventtime - anchor <= duration:
            return False
        grouped[e.src].append(e.eventtime - anchor)
    if len(grouped) != hosts or len({e.dst for e in rows}) != 1:
        return False
    for times in grouped.values():
        if len(times) < 2:
            return False
        if p["mode"] == "fleet":
            # Each host has a fixed, unknown phase in [0, interval). Intersect
            # all the possible phases, allowing one second for event rounding.
            displacement = 0.375 * jitter * interval + 1
            offsets = [t - i * interval for i, t in enumerate(times)]
            if len(times) not in {duration // interval, duration // interval + 1} or max(
                0, max(offsets) - displacement
            ) > min(interval, min(offsets) + displacement):
                return False
        elif any(abs(b - a - interval) > jitter * interval + 1 for a, b in pairwise(times)):
            return False
    return True


def _flows(pos: Rows, neg: Rows, p: dict[str, Any]) -> bool:
    def cv(rows: Rows) -> float:
        values = [e.out_bytes or 0 for e in rows]
        return statistics.pstdev(values) / statistics.fmean(values)

    return (
        len(pos) == len(neg) == p["sessions"]
        and len({e.src for e in pos + neg}) == 1
        and all(e.dpt == 443 and e.action == "accept" and (e.out_bytes or 0) > 0 for e in pos + neg)
        and len({e.dst for e in pos}) == 1
        and len({e.dst for e in neg}) > 1
        and all(b.eventtime - a.eventtime == p["interval_s"] for a, b in pairwise(pos))
        and len({b.eventtime - a.eventtime for a, b in pairwise(neg)}) > 1
        and all(
            p["out_bytes"][0] <= (e.out_bytes or 0) <= p["out_bytes"][1]
            and p["in_bytes"][0] <= (e.in_bytes or 0) <= p["in_bytes"][1]
            for e in pos
        )
        and cv(pos) < cv(neg)
    )


def compare_context(
    plan: ScenarioPlan, pos: Rows, neg: Rows, entities: EntityModel
) -> ValidationCheck:
    tid = plan.technique_id
    p = plan.effective_params
    pools = {name: set(values) for name, values in inventory(tid, entities).items()}
    proxy = pools.pop("approved_proxy", set())

    def check(ok: bool | None, expected: str, observed: str) -> ValidationCheck:
        return ValidationCheck(
            id="control-separated",
            status="not_run" if ok is None else "pass" if ok else "fail",
            expected=expected,
            observed=f"Synthetic inventory: {observed}",
            detail="Lab roles apply only to this plan. No external enrichment was queried.",
        )

    if (
        not pools
        or not all(pools.values())
        or sum(map(len, pools.values())) != len(set.union(*pools.values()))
    ):
        return check(None, "distinct synthetic roles", "required pools absent or overlapping")
    hosts = pools["internal_hosts"]
    if tid == "REP-024":
        if not proxy:
            return check(None, "a dedicated proxy", "no approved proxy assigned")
        a, b = _relay(pos, p, pools), _relay(neg, p, pools)
        return check(
            a in hosts - proxy and b in proxy,
            "matched relay legs with only the benign host approved",
            f"paired positive relay {a}, paired benign relay {b}, approved {next(iter(proxy))}",
        )
    if tid in {"REP-028", "REP-052", "REP-054"}:
        fanin = tid == "REP-054"
        role = "mgmt_hosts" if tid == "REP-028" else "server_hosts"
        positive = {e.dst if fanin else e.src for e in pos}
        benign = {e.dst if fanin else e.src for e in neg}
        shape = all(
            (
                _admin(rows, p)
                if tid == "REP-028"
                else _shares(rows, p, pools["internal_targets"], fanin)
            )
            for rows in (pos, neg)
        )
        return check(
            shape
            and len(positive) == len(benign) == 1
            and positive <= hosts
            and benign <= pools[role],
            f"matching behavior on a workstation and a host in {role}",
            f"shape valid={shape}, workstation={positive<=hosts}, {role}={benign<=pools[role]}",
        )
    known = pools["benign_external"]
    valid = all(e.src in hosts and e.dst in known for e in neg) and all(e.src in hosts for e in pos)
    if tid == "REP-006":
        destinations = {e.dst for e in pos}
        outside = destinations - known
        allowed = pools["internal_targets"] | pools["sweep_hosts"] | pools["adversary_external"]
        return check(
            valid
            and len({e.src for e in pos}) == len({e.src for e in neg}) == 1
            and pos[0].src != neg[0].src
            and len(destinations) == p["unique_dst"]
            and len({e.dst for e in neg}) == min(len(known), max(3, p["unique_dst"] // 2))
            and neg[-1].eventtime - neg[0].eventtime <= p["window_min"] * 60
            and bool(outside)
            and outside <= allowed,
            "only benign fan-out stays inside the known destination set",
            f"{len(outside)} other positive destinations, valid pools={valid}",
        )
    valid = valid and all(e.dst in pools["adversary_external"] for e in pos)
    if tid == "REP-023":
        return check(
            valid and _flows(pos, neg, p),
            "regular low-variance 443 flows vs irregular browsing",
            f"destination roles valid={valid}, distinct peers "
            f"{len({e.dst for e in pos})} vs {len({e.dst for e in neg})}",
        )
    assert tid == "REP-012"
    shape = (
        _callbacks(pos, p, p["hosts"], plan.anchor_epoch)
        and _callbacks(neg, p, 1, plan.anchor_epoch)
        and all(
            e.dpt and p["out_bytes"][0] <= (e.out_bytes or 0) <= p["out_bytes"][1]
            for e in pos + neg
        )
        and len({e.dpt for e in pos + neg}) == 1
        and neg[0].src not in {e.src for e in pos}
    )
    if p["mode"] == "jitter" and shape and valid:
        return check(
            None,
            "independent service context",
            "one host on each side, destination pool alone is insufficient",
        )
    return check(
        valid and shape,
        "multiple hosts at one shared period vs one scheduled host",
        f"cadence and host counts valid={shape}, destination roles valid={valid}",
    )


def contextual(tid: str) -> bool:
    return tid in _POOLS
