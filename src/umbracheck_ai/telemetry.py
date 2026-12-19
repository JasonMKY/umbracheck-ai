"""Strict, passive extraction from operator-selected local records."""

import hashlib
import hmac
import ipaddress
import json
import math
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, BinaryIO

LIMIT = 65536
VOCAB = {
    "guard": {"failure", "success", "would_limit", "limited", "denied", "capacity"},
    "idp": {"failure", "success", "grant", "revoke"},
    "agent": {"scanner_child", "unexpected_gateway", "tool_change", "policy_denial"},
    "endpoint": {"new_admin", "new_listener", "guard_disabled", "malware_alert"},
}
RESPONSE = {
    "peer_indicator": (2, "Recheck the local feed reference, timing and shared address history."),
    "siem_alert": (2, "Confirm the Wazuh rule and level against the original alert."),
    "file_change": (2, "Check the monitored file and verify the deployment approval."),
    "volume_outlier": (
        2,
        "Check transfer approval, backups and service changes before escalation.",
    ),
    "ids": (3, "Confirm the signature at the sensor and compare endpoint evidence."),
    "fanout": (2, "Check authorized scans and service inventory before escalation."),
    "rare_service": (
        1,
        "Check change tickets and listener ownership against the trained baseline.",
    ),
    "auth_burst": (2, "Review authentication failures and shared client addresses."),
    "success_after_failures": (
        3,
        "Check sign-in history and verify the account through a trusted channel.",
    ),
    "agent_chain": (3, "Correlate the process tree with approved model gateway traffic."),
    "scanner_child": (2, "Verify the initiating agent and approved job schedule."),
    "unexpected_gateway": (2, "Review model gateway allowlists and recent deployments."),
    "tool_change": (2, "Compare the tool manifest with the last approved version."),
    "policy_denial": (1, "Review which tool permission was denied."),
    "new_admin": (2, "Confirm the change with the role owner and check approvals."),
    "new_listener": (1, "Check service ownership and bind scope."),
    "guard_disabled": (3, "Verify endpoint controls using independent telemetry."),
    "malware_alert": (
        3,
        "Preserve the endpoint alert and review containment with the incident lead.",
    ),
    "grant_after_login": (2, "Confirm recent sign-in and privilege approval records."),
    "would_limit": (2, "Review the login threshold in observation mode."),
    "limited": (2, "A temporary restriction started. Check for a later denied request."),
    "denied": (1, "One request was refused. Verify other sessions separately."),
    "capacity": (3, "Guard capacity reached. Check dropped coverage and worker limits."),
    "cleartext": (2, "Review transport security for the declared service."),
}


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def parse(line: bytes) -> dict[str, Any]:
    if len(line) > LIMIT:
        raise ValueError("oversize")
    obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise TypeError("object required")
    return obj


def lines(stream: BinaryIO) -> Iterator[bytes]:
    while chunk := stream.readline(LIMIT + 1):
        if len(chunk) > LIMIT:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(LIMIT + 1)
            yield b""
        elif chunk.strip():
            yield chunk.rstrip(b"\r\n")


def timestamp(value: Any) -> float:
    if isinstance(value, str):
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            raise ValueError("timezone needed")
        value = dt.timestamp()
    if (
        type(value) not in (float, int)
        or not math.isfinite(value)
        or not 0 < value <= time.time() + 300
    ):
        raise ValueError("bad timestamp")
    return float(value)


def alias(key: bytes, value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("address required")
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return hmac.new(key, ip.packed, "sha256").hexdigest()[:24]


@dataclass(frozen=True)
class Observation:
    ts: float
    source: str
    kind: str
    peer: str
    asset: str
    port: int
    proto: str
    signature: int
    raw_hash: str
    volumes: tuple[int, int] | None


def decode(line: bytes, key: bytes) -> Observation | None:
    d = parse(line)
    signature = 0
    if sum(k in d for k in ("event_type", "id.orig_h", "rule", "ActionType", "source")) != 1:
        raise ValueError("ambiguous input")
    if "rule" in d:
        rule = d["rule"]
        level, code = rule["level"], rule["id"]
        if type(level) is not int or not 0 <= level <= 16:
            raise ValueError("level")
        if level < 10:
            return None
        if (
            not isinstance(code, str)
            or not code.isascii()
            or not code.isdecimal()
            or not 0 < int(code) <= 999999
        ):
            raise ValueError("rule id")
        source, kind, signature = "wazuh", "siem_alert", int(code)
        stamp, src, dst = d["timestamp"], d["data"]["srcip"], d["agent"]["ip"]
        port, proto = 0, "other"
    elif "ActionType" in d:
        # Only inbound accepts are comparable to server-side service baselines.
        if d["ActionType"] not in ("InboundConnectionAccepted", "ConnectionSuccess"):
            return None
        inbound = d["ActionType"] == "InboundConnectionAccepted"
        source, kind = "defender", "flow" if inbound else "connection"
        stamp, src, dst = d["Timestamp"], d["RemoteIP"], d["LocalIP"]
        port, proto = d["LocalPort" if inbound else "RemotePort"], d["Protocol"]
        if not port:
            raise ValueError("missing port")
    elif "event_type" in d:
        if d["event_type"] not in ("alert", "flow"):
            return None
        source = "eve"
        kind = d["event_type"]
        if kind == "alert":
            if not isinstance(d["alert"], dict):
                raise ValueError("alert")
            signature = d["alert"]["signature_id"]
            if type(signature) is not int or not 0 < signature < 2**32:
                raise ValueError("signature")
        stamp = d["timestamp"]
        src, dst, port = d["src_ip"], d["dest_ip"], d.get("dest_port", 0)
        proto = d.get("proto", "other")
    elif "id.orig_h" in d:
        source, kind = "zeek", "flow"
        stamp = d["ts"]
        src, dst, port = d["id.orig_h"], d["id.resp_h"], d["id.resp_p"]
        proto = d["proto"]
    else:
        source, kind = d["source"], d["event"]
        if source not in VOCAB or kind not in VOCAB[source]:
            raise ValueError("unknown event")
        stamp = d["ts"]
        src, dst, port = d["peer"], d["asset"], 0
        proto = "other"
    if type(port) is not int or not 0 <= port <= 65535 or not isinstance(proto, str):
        raise ValueError("invalid protocol or port")
    proto = proto.lower()
    if proto not in ("tcp", "udp", "icmp", "icmpv6"):
        proto = "other"
    volumes = None
    if kind == "flow":
        if source == "eve":
            stats = d.get("flow", {})
            if not isinstance(stats, dict):
                raise TypeError("flow statistics")
            sent, received = stats.get("bytes_toserver"), stats.get("bytes_toclient")
        else:
            sent, received = d.get("orig_bytes"), d.get("resp_bytes")
        if sent is not None and received is not None:
            if any(type(v) is not int or not 0 <= v < 2**63 for v in (sent, received)):
                raise ValueError("invalid byte count")
            volumes = (sent, received)
    return Observation(
        timestamp(stamp),
        source,
        kind,
        alias(key, src),
        alias(key, dst),
        port,
        proto,
        signature,
        hashlib.sha256(line).hexdigest(),
        volumes,
    )


def audit(config: bytes) -> list[dict[str, Any]]:
    """Static checks only. No tool discovery, file expansion, command execution or network."""
    servers = parse(config)["mcpServers"]
    if not isinstance(servers, dict) or len(servers) > 100:
        raise ValueError("invalid MCP inventory")
    results = []
    for i, s in enumerate(servers.values(), 1):
        if not isinstance(s, dict):
            raise TypeError("invalid server")
        flags = []
        if "url" in s:
            if not str(s["url"]).lower().startswith("https://"):
                flags.append("review-transport")
            if not s.get("headers") and not s.get("auth"):
                flags.append("verify-remote-auth")
        if s.get("env") or s.get("headers"):
            flags.append("review-secret-handling")
        if s.get("command"):
            flags.append("verify-local-command-and-version")
        scopes = s.get("scopes", [])
        if not isinstance(scopes, list):
            raise TypeError("invalid scopes")
        if set(scopes) & {"*", "admin"} or {"read", "send"}.issubset(scopes):
            flags.append("review-excessive-access")
        results.append({"ordinal": i, "checks": flags})
    return results
