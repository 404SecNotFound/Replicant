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
"""Tier 0 comparisons of identities, histories and ordered events in a generated plan."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from collections.abc import Callable
from ipaddress import IPv4Address
from itertools import pairwise

from replicant.core.models import EventRecord
from replicant.scenario.engine import (
    _IPS_STAGES,
    VPN_HISTORY_SPAN_S,
    VPN_SOURCE_PREFIX,
    ScenarioPlan,
    _off_hours_window,
)

Rows = list[EventRecord]
Measurement = tuple[bool, str]


def volume_history(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    """REP-005 has exactly three prior buckets and one current one per host."""
    n = int(plan.effective_params["sessions"])
    target = int(plan.effective_params["total_out_mb"]) * 1_000_000
    start, span = _off_hours_window(plan.anchor_epoch, 6 * 3600)
    totals = []
    for rows in (positive, negative):
        if len(rows) != 4 * n or not all(e.src and (e.out_bytes or 0) > 0 for e in rows):
            return False, f"expected four complete {n}-session buckets per source"
        if len({e.src for e in rows}) != 1 or any(
            not start + (i // n) * span // 4 <= e.eventtime < start + (i // n + 1) * span // 4
            for i, e in enumerate(rows)
        ):
            return False, "history and current traffic must be ordered on the same host"
        totals.append(
            [sum(e.out_bytes or 0 for e in rows[i : i + n]) for i in range(0, len(rows), n)]
        )
    pos, benign = totals
    matched = all(
        (a.eventtime, a.out_bytes, a.dst, a.dpt) == (b.eventtime, b.out_bytes, b.dst, b.dpt)
        for a, b in zip(positive[-n:], negative[-n:], strict=True)
    )
    ok = (
        positive[0].src != negative[0].src
        and matched
        and max(pos[:-1]) <= 600_000  # 500 KB with 20% per-session jitter
        and all(0.75 * target <= value <= 1.25 * target for value in benign)
    )
    return ok, f"outbound bytes per bucket: positive {pos}, benign {benign}, matched={matched}"


def propagation(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    for rows, steady in ((positive, False), (negative, True)):
        generations: dict[int, Rows] = defaultdict(list)
        for e in rows:
            if not e.src or not e.dst or e.action not in {"deny", "accept"} or e.dpt != p["port"]:
                return False, "invalid probe endpoint, action or port"
            generations[(e.eventtime - plan.anchor_epoch) // p["gen_gap_s"]].append(e)
        if set(generations) != set(range(p["generations"])):
            return False, f"unexpected generation windows {sorted(generations)}"
        expected: set[str | None] = set()
        for index in range(p["generations"]):
            group = generations[index]
            counts = Counter(e.src for e in group)
            sources = set(counts)
            if not index:
                if not steady and len(sources) != p["seed_hosts"]:
                    return False, f"started with {len(sources)} sources"
            elif sources != expected:
                return False, f"{rows[0].control} generation {index} has a broken source join"
            if set(counts.values()) != {p["fanout"]}:
                return False, f"incorrect per-source count in generation {index}"
            expected = (
                sources if steady else {e.dst for e in group if e.action == "accept"} - sources
            )
    return True, f'{p["generations"]} joined generations and a stable benign source set'


def sessions(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    interval = p["share_interval_s"]
    if len(positive) != len(negative) or any(
        (a.src, a.eventtime) != (b.src, b.eventtime)
        for a, b in zip(positive, negative, strict=True)
    ):
        return False, "host or session timelines differ"
    cvs = []
    for rows in (positive, negative):
        grouped: dict[int, Rows] = defaultdict(list)
        for e in rows:
            if (
                e.session_id is None
                or not e.src
                or not e.dst
                or e.dpt != p["dpt"]
                or e.proto != 6
                or e.spt is None
                or not 1 <= e.spt <= 65535
                or (e.in_bytes or 0) <= 0
                or (e.out_bytes or 0) <= 0
            ):
                return False, "incomplete session, port or byte fields"
            grouped[e.session_id].append(e)
        if len(grouped) != p["sessions"]:
            return False, f'{len(grouped)} distinct sessions, expected {p["sessions"]}'
        for group in grouped.values():
            if (
                len(group) != p["session_min"] * 60 // interval
                or len(group) < 2
                or len({(e.src, e.spt, e.dst) for e in group}) != 1
                or any(
                    e.eventtime != group[0].eventtime + i * interval
                    or e.extra.get("duration") != str((i + 1) * interval)
                    for i, e in enumerate(group)
                )
            ):
                return False, "broken session flow, share cadence or duration"
            values = [e.out_bytes or 0 for e in group]
            cvs.append(statistics.pstdev(values) / statistics.fmean(values))
    steady = all(
        (e.in_bytes or 0) < 1000
        and (e.out_bytes or 0) < 1000
        and 0.8 <= (e.in_bytes or 0) / (e.out_bytes or 1) <= 1.25
        for e in positive
    )
    highest, lowest = max(cvs[: p["sessions"]]), min(cvs[p["sessions"] :])
    return steady and highest < 0.3 < lowest, (
        f"small symmetric shares={steady}, outbound CV positive max {highest:.3f}, "
        f"benign min {lowest:.3f}"
    )


def login_path(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    for rows, star in ((positive, False), (negative, True)):
        entry = rows[0]
        host = entry.extra.get("tunnelip")
        if (
            entry.subtype != "vpn"
            or entry.action != "tunnel-up"
            or not host
            or not entry.duser
            or len(rows) != 2 * p["path_len"] - 1
        ):
            return False, "missing VPN entry or incomplete path"
        users = [entry.duser]
        seen = {host}
        previous = entry.eventtime
        for i in range(1, len(rows), 2):
            login, leg = rows[i : i + 2]
            if not (
                login.subtype == "system"
                and login.action == "login"
                and login.duser
                and leg.subtype == "forward"
                and leg.action == "accept"
                and previous < login.eventtime < leg.eventtime
                and login.src == leg.src == host
                and leg.dst
                and leg.dst not in seen
            ):
                return False, f"{entry.control} login or flow join failed at hop {len(users)}"
            seen.add(leg.dst)
            users.append(login.duser)
            previous = leg.eventtime
            if not star:
                host = leg.dst
        switches = [i for i in range(1, len(users)) if users[i] != users[i - 1]]
        if star:
            if switches:
                return False, "benign administrator changed identity"
        elif (
            len(set(users)) != p["users"]
            or len(switches) != p["users"] - 1
            or switches[:1] != ([p["switch_at_hop"]] if p["users"] > 1 else [])
        ):
            return False, f"unexpected identity switches at hops {switches}"
    return True, f'{p["path_len"]} joined hosts, {p["users"]} identities and one benign hub'


def probe_graph(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    low, high = p["gap_s"]
    ranges = []
    for rows in (positive, negative):
        graph: dict[str, set[tuple[str, int]]] = defaultdict(set)
        for e in rows:
            if not e.src or not e.dst or not e.dpt or e.action != "deny":
                return False, "expected complete denied traffic"
            graph[e.src].add((e.dst, e.dpt))
        if (
            len(graph) != p["src_pool"]
            or len(rows) != p["total_probes"]
            or any(not low <= b.eventtime - a.eventtime <= high for a, b in pairwise(rows))
        ):
            return False, "incorrect source pool, event count or gap"
        sizes = [len(v) for v in graph.values()]
        ranges.append((min(sizes), max(sizes)))
    return ranges[0][0] > 2 >= ranges[1][1], f"distinct targets per source (min, max) {ranges}"


# Stage keys are visible on IPS alerts, including both critical stages. Never
# grade by extra["stage"], which only the positive plan contains.
_STAGES = (
    ("low", "incoming"),
    ("medium", "incoming"),
    ("high", "incoming"),
    ("critical", "incoming"),
    ("critical", "outgoing"),
)
_SIGNATURES = tuple({sid for _, sid in signatures} for _, _, signatures in _IPS_STAGES)


def alert_order(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    wanted = list(range(p["stages"]))
    low, high = p["hits_per_stage"]
    groups: dict[tuple[str, str], Rows] = defaultdict(list)

    def stage(e: EventRecord) -> int:
        key = e.extra.get("ips_severity"), e.extra.get("direction")
        return next(
            (
                i
                for i, k in enumerate(_STAGES)
                if k == key and e.extra.get("attackid") in _SIGNATURES[i]
            ),
            -1,
        )

    def content(rows: Rows) -> Counter[tuple[int, str, str]]:
        return Counter((stage(e), e.extra.get("attackid", ""), e.action) for e in rows)

    for e in positive + negative:
        if not e.src or not e.dst or e.src == e.dst or e.subtype != "ips":
            return False, "missing endpoint or IPS alert"
        pair = (e.dst, e.src) if e.extra.get("direction") == "outgoing" else (e.src, e.dst)
        if e.control == "positive":
            if pair != (positive[0].src, positive[0].dst):
                return False, "stage changed endpoint pair or direction"
        else:
            groups[pair].append(e)
    sequence = [stage(e) for e in positive]
    counts = Counter(sequence)
    if (
        sorted(counts) != wanted
        or sequence != sorted(sequence)
        or any(not low <= count <= high for count in counts.values())
        or any(a.eventtime >= b.eventtime for a, b in pairwise(positive))
    ):
        return False, f"expected increasing IPS stages, observed counts {dict(counts)}"
    reversed_pairs = 0
    for pair, group in groups.items():
        if pair == (positive[0].src, positive[0].dst):
            return False, "benign alerts overlap the positive pair"
        progress = 0
        for e in group:
            if stage(e) == progress:
                progress += 1
                if progress == len(wanted):
                    return False, "ordered stages also present on a benign pair"
        if (
            content(group) == content(positive)
            and [stage(e) for e in group] == sequence[::-1]
            and all(a.eventtime < b.eventtime for a, b in pairwise(group))
        ):
            reversed_pairs += 1
    return (
        reversed_pairs == 1 and len(negative) == len(positive) + p["noise_alerts"],
        f"{len(counts)} ordered stages, {reversed_pairs} matched reversed pairs",
    )


def dialog(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    for rows, reverse in ((positive, False), (negative, True)):
        alerts: dict[str, Rows] = defaultdict(list)
        inbound: dict[str, Rows] = defaultdict(list)
        outbound: dict[str, Rows] = defaultdict(list)
        for e in rows:
            if not e.src or not e.dst:
                return False, "incomplete dialog endpoints"
            if e.subtype == "ips":
                alerts[e.dst].append(e)
            elif e.action == "accept" and e.extra.get("trandisp") == "dnat":
                inbound[e.dst].append(e)
            elif e.action == "accept" and e.extra.get("trandisp") == "snat":
                outbound[e.src].append(e)
            else:
                return False, "invalid continuation or egress"
        if reverse:
            joined = alerts.keys() & inbound.keys() & outbound.keys()
            if (
                len(joined) != 1
                or len(inbound) != 1
                or len(outbound) != 2
                or sum(map(len, alerts.values())) != p["noise_alerts"] + 2
            ):
                return False, "missing reversed or unrelated benign dialog"
            victim = next(iter(joined))
            if not (
                len(alerts[victim]) == len(inbound[victim]) == len(outbound[victim]) == 1
                and len(alerts.keys() & outbound.keys()) == 1
                and outbound[victim][-1].eventtime < inbound[victim][0].eventtime
                and inbound[victim][-1].eventtime < alerts[victim][0].eventtime
                and alerts[victim][0].src == inbound[victim][0].src
            ):
                return False, "benign dialog no longer reversed"
        else:
            if not (
                alerts.keys() == inbound.keys() == outbound.keys() and len(alerts) == p["chains"]
            ):
                return False, "alert, continuation and egress do not join on all victims"
            for host, hits in alerts.items():
                inc, out = inbound[host], outbound[host]
                for group, key in (
                    (hits, "alert_hits"),
                    (inc, "inbound_sessions"),
                    (out, "outbound_sessions"),
                ):
                    lo, hi = p[key]
                    if not lo <= len(group) <= hi:
                        return False, f"{key} count outside preset for victim {host}"
                if not (
                    len({e.src for e in hits + inc}) == 1
                    and hits[-1].eventtime < inc[0].eventtime
                    and inc[-1].eventtime < out[0].eventtime
                ):
                    return False, f"attacker or chronology changed for victim {host}"
    return True, f'{p["chains"]} ordered dialogs, reversed and unjoined controls'


def vpn_history(plan: ScenarioPlan, positive: Rows, negative: Rows) -> Measurement:
    p = plan.effective_params
    start = plan.anchor_epoch + VPN_HISTORY_SPAN_S
    users: set[str] = set()
    for rows, novel in ((positive, True), (negative, False)):
        history: dict[str, Counter[int]] = defaultdict(Counter)
        addresses: dict[str, set[str]] = defaultdict(set)
        test = []
        for e in rows:
            if (
                not e.duser
                or not e.src
                or e.action != "tunnel-up"
                or e.subtype != "vpn"
                or not plan.anchor_epoch <= e.eventtime < start + 60 * p["window_min"]
            ):
                return False, "missing login identity or outside history and evaluation windows"
            try:
                net = int(IPv4Address(e.src)) >> (32 - VPN_SOURCE_PREFIX)
            except ValueError:
                return False, "invalid VPN address"
            if e.eventtime < start:
                history[e.duser][net] += 1
                addresses[e.duser].add(e.src)
            else:
                test.append((e.duser, e.src, net))
        lo, hi = p["history_logins_each"]
        if (
            len(history) != p["users"]
            or users.intersection(history)
            or any(len(h) != 2 or not lo <= h.total() <= hi for h in history.values())
        ):
            return False, "expected independent populations with two networks per user"
        users.update(history)
        fresh = [(u, ip, net) for u, ip, net in test if ip not in addresses[u]]
        if len(fresh) != p["novel_logins"] or len(set(fresh)) != 1:
            return False, f"{len(fresh)} logins from fresh addresses"
        who, ip, net = fresh[0]
        if (
            who not in history
            or any(ip in ips for ips in addresses.values())
            or not any(other != who and net in h for other, h in history.items())
            or (net not in history[who]) != novel
            or (not novel and history[who][net] >= max(history[who].values()))
        ):
            return False, f"{rows[0].control} network does not match per-user history"
    return True, f"fresh addresses in a new and a rare known /{VPN_SOURCE_PREFIX} per user"


COMPARISONS: dict[str, Callable[[ScenarioPlan, Rows, Rows], Measurement]] = {
    "REP-005": volume_history,
    "REP-013": propagation,
    "REP-014": sessions,
    "REP-018": login_path,
    "REP-019": probe_graph,
    "REP-022": alert_order,
    "REP-043": dialog,
    "REP-046": vpn_history,
}
