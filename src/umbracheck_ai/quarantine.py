"""Bounded, operator-controlled isolation of a peer on one asyncio TCP service."""

import asyncio
import ipaddress
import math
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def canonical(value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("single address required")
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError("unicast peer required")
    return str(ip)


class PeerQuarantine:
    """Only a trusted local owner holding this instance can change its policy state."""

    def __init__(
        self,
        *,
        eligible: tuple[str, ...],
        protected: tuple[str, ...] = (),
        direct_peer: bool = False,
        enforce: bool = False,
        max_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ):
        if (
            direct_peer is not True
            or type(enforce) is not bool
            or type(max_seconds) is not int
            or not 1 <= max_seconds <= 300
            or not 1 <= len(eligible) <= 256
        ):
            raise ValueError("review the service and policy")
        self.eligible = frozenset(canonical(value) for value in eligible)
        self.protected = tuple(ipaddress.ip_network(s) for s in protected)
        if any(getattr(net.network_address, "ipv4_mapped", None) for net in self.protected):
            raise ValueError("use canonical IPv4 exclusions")
        self.max_seconds, self.clock, self._enforce = max_seconds, clock, enforce
        self._until: dict[str, float] = {}
        self._lock = threading.Lock()
        self.refused = self.would_refuse = 0

    @property
    def enforce(self) -> bool:
        return self._enforce

    def hold(self, address: str, seconds: int, *, approved: bool = False) -> dict[str, Any]:
        peer = canonical(address)
        if (
            peer not in self.eligible
            or any(ipaddress.ip_address(peer) in n for n in self.protected)
            or type(seconds) is not int
            or not 1 <= seconds <= self.max_seconds
            or (self.enforce and approved is not True)
        ):
            raise PermissionError("outside policy or missing approval")
        with self._lock:
            now = self.clock()
            if self._until.get(peer, 0) > now:
                raise ValueError("release the current hold first")
            self._until[peer] = now + seconds
        return {"enforced": self.enforce, "seconds": seconds}

    def release(self, address: str) -> None:
        with self._lock:
            self._until.pop(canonical(address), None)

    def remaining(self, address: str) -> int:
        with self._lock:
            return max(0, math.ceil(self._until.get(canonical(address), 0) - self.clock()))

    def wrap(self, handler: Handler) -> Handler:
        async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            remote = writer.get_extra_info("peername")
            if remote and self.remaining(remote[0]):
                if self.enforce:
                    self.refused += 1
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except ConnectionError:
                        pass
                    return
                self.would_refuse += 1
            await handler(reader, writer)

        return accept
