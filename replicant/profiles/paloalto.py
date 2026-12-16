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
"""Palo Alto Networks (PAN-OS) vendor profile.

Source of truth for field names, ordering, and severity mapping is
docs/paloalto-cef-reference.md; the eight constructed golden lines there are the
oracle (the golden test reproduces them byte for byte). The profile consumes the
same vendor-neutral EventRecord the FortiGate profile does: techniques emit neutral
``(log_type, subtype)`` categories and this profile maps each to the PAN-OS layout.

All mappings are ``[Unverified]`` against a live PAN-OS build (reference header note).
"""

from __future__ import annotations

from dataclasses import dataclass

from replicant.core.models import CefHeader, EventRecord
from replicant.profiles.base import (
    DetectionMetadata,
    VendorProfile,
    is_inbound,
    mapped_detection_field,
    require,
)

# PAN-OS log level -> CEF severity. Unlike FortiOS this is not reversed; severity
# rises with seriousness (reference s2.3).
_LEVEL_TO_SEVERITY: dict[str, int] = {
    "emergency": 10,
    "critical": 9,
    "alert": 8,
    "error": 6,
    "warning": 5,
    "notice": 3,
    "notification": 3,
    "information": 2,
    "debug": 1,
}

_PROTO: dict[int, str] = {6: "tcp", 17: "udp", 1: "icmp"}


def _ips_action(action: str) -> str:
    # A generic block in this synthetic plan models a packet drop. PAN-OS
    # reserves the literal "block" for a different THREAT subtype.
    if action == "block":
        return "drop"
    if action == "reset":
        return "reset-both"
    raise ValueError("unsupported PAN-OS IPS action")


# Exhaustive mapping for the catalog's signal vocabulary.
# ``None`` records a real loss in the PAN-OS templates; absence from this dict is
# a schema error, not permission to advertise the source field unchanged.
_DETECTION_FIELDS: dict[str, str | None] = {
    "FTNTFGTattack": "PanOSThreatName",
    "FTNTFGTattackid": "PanOSThreatID",
    "FTNTFGTcfgpath": "cs2",
    "FTNTFGTduration": None,
    "FTNTFGTqname": "PanOSDNSQuery",
    "FTNTFGTqtype": "PanOSDNSType",
    "FTNTFGTrcode": "PanOSDNSResponseCode",
    "FTNTFGTreason": "reason",
    "FTNTFGTseverity": "cs2",
    "FTNTFGTsrccountry": "cs4",
    "FTNTFGTtunnelip": "PanOSPrivateIPv4",
    "FTNTFGTxid": None,
    "act": "act",
    "cnt": "cnt",
    "dpt": "dpt",
    "dst": "dst",
    "duser": "duser",
    "externalId": "cn1",
    "in": "in",
    "out": "out",
    "proto": "proto",
    "rt": "rt",
    "src": "src",
}

_DETECTION_FIELDS_BY_FAMILY: dict[tuple[str, str], frozenset[str]] = {
    ("traffic", "forward"): frozenset(
        {
            "act",
            "cnt",
            "dpt",
            "dst",
            "externalId",
            "in",
            "out",
            "proto",
            "rt",
            "src",
        }
    ),
    ("dns", "dns-query"): frozenset(
        {
            "FTNTFGTqname",
            "FTNTFGTqtype",
            "act",
            "cnt",
            "dpt",
            "dst",
            "externalId",
            "proto",
            "rt",
            "src",
        }
    ),
    ("dns", "dns-response"): frozenset(
        {
            "FTNTFGTqname",
            "FTNTFGTqtype",
            "FTNTFGTrcode",
            "act",
            "cnt",
            "dpt",
            "dst",
            "externalId",
            "proto",
            "rt",
            "src",
        }
    ),
    ("utm", "ips"): frozenset(
        {
            "FTNTFGTattack",
            "FTNTFGTattackid",
            "FTNTFGTseverity",
            "act",
            "cnt",
            "dpt",
            "dst",
            "externalId",
            "proto",
            "rt",
            "src",
        }
    ),
    # cn1 on a successful VPN login is TunnelID, never SessionID.
    ("event", "vpn"): frozenset(
        {
            "FTNTFGTreason",
            "FTNTFGTsrccountry",
            "FTNTFGTtunnelip",
            "act",
            "duser",
            "rt",
            "src",
        }
    ),
    ("event", "system"): frozenset(
        {"FTNTFGTcfgpath", "FTNTFGTreason", "act", "duser", "rt", "src"}
    ),
}


def _proto(proto: int | None) -> str:
    return _PROTO.get(proto, str(proto)) if proto is not None else ""


@dataclass(frozen=True)
class PanOSDevice:
    """Per-device identity constants. Defaults match the reference golden lines."""

    vendor: str = "Palo Alto Networks"
    product: str = "PAN-OS"
    version: str = "11.1.2"
    hostname: str = "PA-LAB-01"
    serial: str = "007051000054321"
    vsys: str = "vsys1"
    src_zone: str = "trust"
    dst_zone: str = "untrust"
    inbound_intf: str = "ethernet1/2"
    outbound_intf: str = "ethernet1/1"
    nat_ip: str = "198.51.100.10"


class PaloAltoProfile(VendorProfile):
    def __init__(self, device: PanOSDevice | None = None) -> None:
        self.device = device or PanOSDevice()

    @property
    def name(self) -> str:
        return "paloalto"

    @property
    def hostname(self) -> str:
        return self.device.hostname

    @property
    def accepted_as(self) -> str:
        # [Unverified] the exact LogRhythm log-source type name for PAN-OS CEF;
        # named honestly for PAN-OS rather than inheriting the FortiGate parser.
        return "Syslog - Palo Alto Networks PAN-OS CEF"

    def severity(self, level: str) -> int:
        try:
            return _LEVEL_TO_SEVERITY[level.lower()]
        except KeyError as exc:
            raise ValueError(f"unknown PAN-OS level: {level!r}") from exc

    def render(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        key = (event.log_type, event.subtype)
        if key == ("traffic", "forward"):
            return self._traffic_forward(event)
        if key == ("dns", "dns-query"):
            return self._dns_query(event)
        if key == ("dns", "dns-response"):
            return self._dns_response(event)
        if key == ("utm", "ips"):
            return self._threat_ips(event)
        if key == ("event", "vpn"):
            return self._globalprotect(event)
        if key == ("event", "system"):
            return self._system(event)
        raise ValueError(f"unsupported PAN-OS log type '{event.log_type}:{event.subtype}'")

    def detection_metadata(
        self,
        log_type: str,
        subtype: str,
        signature_id: str,
        action: str | None,
    ) -> DetectionMetadata:
        """Describe the stable CEF fields emitted by the matching PAN-OS template."""

        key = (log_type, subtype)
        if key == ("traffic", "forward"):
            accepted = action == "accept"
            event_id = "end" if accepted else "deny"
            return DetectionMetadata(
                "TRAFFIC",
                event_id,
                event_id,
                "allow" if accepted else "deny",
                "Primary PAN-OS CEF name and signature ID",
            )
        if key in {("dns", "dns-query"), ("dns", "dns-response")}:
            return DetectionMetadata(
                "TRAFFIC",
                "end",
                "end",
                "allow",
                "Primary PAN-OS CEF name and signature ID",
            )
        if key == ("utm", "ips"):
            return DetectionMetadata(
                "THREAT",
                "vulnerability",
                "vulnerability",
                _ips_action(action) if action is not None else None,
                "Primary PAN-OS CEF name and signature ID",
            )
        if key == ("event", "vpn"):
            native_action = "deny" if action == "ssl-login-fail" else "allow"
            return DetectionMetadata(
                "GLOBALPROTECT",
                "globalprotect",
                "globalprotect",
                native_action,
                "Primary PAN-OS CEF name and signature ID",
            )
        if key == ("event", "system"):
            if action in {"Add", "Edit", "Delete"}:
                # A configuration change (REP-028) is a CONFIG log, not SYSTEM.
                return DetectionMetadata(
                    "CONFIG",
                    "config",
                    "config",
                    action.lower(),
                    "Primary PAN-OS CEF name and signature ID",
                )
            return DetectionMetadata(
                "SYSTEM",
                "general",
                "general",
                action,
                "Primary PAN-OS CEF name and signature ID",
            )
        raise ValueError(f"unsupported PAN-OS log type '{log_type}:{subtype}'")

    def detection_field_name(
        self,
        field: str,
        *,
        log_type: str,
        subtype: str,
    ) -> str | None:
        native = mapped_detection_field(_DETECTION_FIELDS, field)
        family = (log_type, subtype)
        try:
            supported = _DETECTION_FIELDS_BY_FAMILY[family]
        except KeyError as exc:
            raise ValueError(f"unsupported PAN-OS log type '{log_type}:{subtype}'") from exc
        return native if field in supported else None

    # -- helpers ---------------------------------------------------------------

    def _header(self, sigid: str, name: str, level: str) -> CefHeader:
        return CefHeader(
            version=0,
            device_vendor=self.device.vendor,
            device_product=self.device.product,
            device_version=self.device.version,
            signature_id=sigid,
            name=name,
            severity=self.severity(level),
        )

    # -- templates -------------------------------------------------------------

    def _traffic_forward(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        e = event.extra
        accept = event.action == "accept"
        sigid = "end" if accept else "deny"
        act = "allow" if accept else "deny"
        app = e.get("app") or e.get("service", "")
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["src"] = require(event.src, "src")
        ext["dst"] = require(event.dst, "dst")
        ext["spt"] = require(event.spt, "spt")
        ext["dpt"] = require(event.dpt, "dpt")
        ext["proto"] = _proto(event.proto)
        ext["act"] = act
        ext["app"] = app
        ext["cs1Label"] = "Rule"
        ext["cs1"] = f"policy-{e['policyid']}"
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        # An inbound session enters on the untrust side, so zones and interfaces
        # swap, and the egress source NAT does not apply to it. The destination
        # NAT an inbound session would carry is not emitted. Until 2026-10-19
        # every traffic record took the egress shape.
        inbound = is_inbound(event)
        d = self.device
        ext["cs4Label"] = "Source Zone"
        ext["cs4"] = d.dst_zone if inbound else d.src_zone
        ext["cs5Label"] = "Destination Zone"
        ext["cs5"] = d.src_zone if inbound else d.dst_zone
        ext["deviceInboundInterface"] = d.outbound_intf if inbound else d.inbound_intf
        ext["deviceOutboundInterface"] = d.inbound_intf if inbound else d.outbound_intf
        if accept and not inbound:
            ext["sourceTranslatedAddress"] = self.device.nat_ip
            ext["sourceTranslatedPort"] = require(event.spt, "spt")
        ext["cn1Label"] = "SessionID"
        ext["cn1"] = require(event.session_id, "session_id")
        ext["cnt"] = "1"
        ext["in"] = require(event.in_bytes, "in_bytes")
        ext["out"] = require(event.out_bytes, "out_bytes")
        ext["PanOSPacketsReceived"] = e["rcvdpkt"]
        ext["PanOSPacketsSent"] = e["sentpkt"]
        ext["cs6Label"] = "LogProfile"
        ext["cs6"] = "default"
        return self._header(sigid, "TRAFFIC", event.level), ext

    def _dns_query(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        e = event.extra
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["src"] = require(event.src, "src")
        ext["dst"] = require(event.dst, "dst")
        ext["spt"] = require(event.spt, "spt")
        ext["dpt"] = require(event.dpt, "dpt")
        ext["proto"] = _proto(event.proto)
        ext["act"] = "allow"
        ext["app"] = "dns"
        ext["cs1Label"] = "Rule"
        ext["cs1"] = f"policy-{e['policyid']}"
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        ext["cs4Label"] = "Source Zone"
        ext["cs4"] = self.device.src_zone
        ext["cs5Label"] = "Destination Zone"
        ext["cs5"] = self.device.dst_zone
        ext["deviceInboundInterface"] = self.device.inbound_intf
        ext["deviceOutboundInterface"] = self.device.outbound_intf
        ext["cn1Label"] = "SessionID"
        ext["cn1"] = require(event.session_id, "session_id")
        ext["PanOSDNSQuery"] = e["qname"]
        ext["PanOSDNSType"] = e["qtype"]
        ext["cnt"] = "1"
        ext["cs6Label"] = "LogProfile"
        ext["cs6"] = "default"
        return self._header("end", "TRAFFIC", event.level), ext

    def _dns_response(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        """DNS resolution outcome. [Unverified] PanOSDNSResponseCode field name."""

        e = event.extra
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["src"] = require(event.src, "src")
        ext["dst"] = require(event.dst, "dst")
        ext["spt"] = require(event.spt, "spt")
        ext["dpt"] = require(event.dpt, "dpt")
        ext["proto"] = _proto(event.proto)
        ext["act"] = "allow"
        ext["app"] = "dns"
        ext["cs1Label"] = "Rule"
        ext["cs1"] = f"policy-{e['policyid']}"
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        ext["cs4Label"] = "Source Zone"
        ext["cs4"] = self.device.src_zone
        ext["cs5Label"] = "Destination Zone"
        ext["cs5"] = self.device.dst_zone
        ext["deviceInboundInterface"] = self.device.inbound_intf
        ext["deviceOutboundInterface"] = self.device.outbound_intf
        ext["cn1Label"] = "SessionID"
        ext["cn1"] = require(event.session_id, "session_id")
        ext["PanOSDNSQuery"] = e["qname"]
        ext["PanOSDNSType"] = e["qtype"]
        ext["PanOSDNSResponseCode"] = e["rcode"]
        if e.get("ipaddr"):
            ext["PanOSDNSResolvedAddress"] = e["ipaddr"]
        ext["cnt"] = "1"
        ext["cs6Label"] = "LogProfile"
        ext["cs6"] = "default"
        return self._header("end", "TRAFFIC", event.level), ext

    def _threat_ips(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        e = event.extra
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["src"] = require(event.src, "src")
        ext["dst"] = require(event.dst, "dst")
        ext["spt"] = require(event.spt, "spt")
        ext["dpt"] = require(event.dpt, "dpt")
        ext["proto"] = _proto(event.proto)
        ext["act"] = _ips_action(event.action)
        ext["app"] = e["service"]
        ext["cs1Label"] = "Rule"
        ext["cs1"] = f"policy-{e['policyid']}"
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        # Zones follow the flow. An incoming attack has the untrusted zone as its
        # source and the trust zone as its destination; an outgoing alert (the
        # REP-022 exfil stage since 2026-10-07) is the reverse.
        outgoing = e.get("direction", "incoming") == "outgoing"
        ext["cs4Label"] = "Source Zone"
        ext["cs4"] = self.device.src_zone if outgoing else self.device.dst_zone
        ext["cs5Label"] = "Destination Zone"
        ext["cs5"] = self.device.dst_zone if outgoing else self.device.src_zone
        ext["cn1Label"] = "SessionID"
        ext["cn1"] = require(event.session_id, "session_id")
        ext["request"] = e["request"]
        ext["PanOSThreatID"] = e["attackid"]
        ext["PanOSThreatName"] = e["attack"]
        ext["cs2Label"] = "Severity"
        ext["cs2"] = e["ips_severity"]
        ext["cn2Label"] = "Direction"
        ext["cn2"] = "0" if e.get("direction", "incoming") == "incoming" else "1"
        ext["cnt"] = e.get("cnt", "1")
        ext["cs6Label"] = "Profile"
        ext["cs6"] = e.get("profile", "default")
        return self._header("vulnerability", "THREAT", event.level), ext

    def _globalprotect(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        e = event.extra
        is_fail = event.action == "ssl-login-fail"
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["duser"] = require(event.duser, "duser")
        ext["suser"] = require(event.duser, "duser")
        ext["src"] = require(event.src, "src")
        ext["act"] = "deny" if is_fail else "allow"
        ext["PanOSEventID"] = "gateway-auth-fail" if is_fail else "gateway-auth-succ"
        ext["PanOSStage"] = "login"
        ext["PanOSAuthMethod"] = e["tunneltype"]
        # Synthetic GeoIP tag, present only for geovelocity scenarios (REP-011).
        if "srccountry" in e:
            ext["cs4Label"] = "Source Region"
            ext["cs4"] = e["srccountry"]
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        if not is_fail:
            ext["cn1Label"] = "TunnelID"
            ext["cn1"] = e["tunnelid"]
            # GlobalProtect's private (tunnel) address, when the engine assigns
            # one (REP-011). Optional so the golden lines keep their order.
            # [Unverified] key name against a live PAN-OS CEF export.
            if "tunnelip" in e:
                ext["PanOSPrivateIPv4"] = e["tunnelip"]
            ext["cs2Label"] = "Group"
            ext["cs2"] = e["group"]
        ext["reason"] = e["reason"]
        ext["msg"] = e["msg"]
        return self._header("globalprotect", "GLOBALPROTECT", event.level), ext

    def _system(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        e = event.extra
        if "cfgpath" in e:
            return self._config(event)
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["duser"] = require(event.duser, "duser")
        ext["suser"] = require(event.duser, "duser")
        ext["src"] = require(event.src, "src")
        ext["act"] = e.get("fgt_action", event.action)
        # Follows the event, as _globalprotect above already does. This was
        # hardcoded to "auth-fail" while PanOSStatus beside it carried the truth,
        # which is the worse half of the bug: the event id is the field a
        # correlation rule matches on, so a successful REP-018 admin login was
        # indexed as an authentication failure while claiming success one key over.
        ext["PanOSEventID"] = "auth-fail" if e.get("status") != "success" else "auth-succ"
        ext["PanOSModule"] = "general"
        ext["PanOSStatus"] = e["status"]
        ext["cs1Label"] = "Client"
        ext["cs1"] = e["method"]
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        ext["reason"] = e["reason"]
        ext["msg"] = e["msg"]
        return self._header("general", "SYSTEM", event.level), ext

    def _config(self, event: EventRecord) -> tuple[CefHeader, dict[str, str]]:
        """A configuration change (REP-028) as a PAN-OS CONFIG log. The command
        and the configuration path follow the file's custom-key convention;
        [Unverified] against a live PAN-OS CEF export (reference s2)."""

        e = event.extra
        ext: dict[str, str] = {}
        ext["rt"] = str(event.eventtime)
        ext["deviceExternalId"] = self.device.serial
        ext["duser"] = require(event.duser, "duser")
        ext["suser"] = require(event.duser, "duser")
        ext["src"] = require(event.src, "src")
        ext["act"] = event.action.lower()
        ext["PanOSCommand"] = event.action.lower()
        ext["cs1Label"] = "Client"
        ext["cs1"] = "Web" if e.get("method") == "https" else e.get("method", "Web")
        ext["cs2Label"] = "Path"
        ext["cs2"] = e["cfgpath"]
        ext["cs3Label"] = "Virtual System"
        ext["cs3"] = self.device.vsys
        ext["PanOSResult"] = "Succeeded"
        ext["cn1Label"] = "Sequence"
        ext["cn1"] = e["cfgtid"]
        ext["msg"] = e["msg"]
        return self._header("config", "CONFIG", event.level), ext
