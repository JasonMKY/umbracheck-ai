"""Local ASGI login throttling. No log, model or MCP input controls enforcement."""

import ipaddress
import logging
import math
import threading
import time
from collections.abc import Callable
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger(__name__)


class LoginGuard:
    """Wrap one explicit POST route on a direct-peer ASGI service, per worker."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        path: str,
        asset: str,
        enforce: bool = False,
        direct_peer: bool = False,
        exclude: tuple[str, ...] = (),
        threshold: int = 8,
        window: int = 60,
        ttl: int = 60,
        capacity: int = 4096,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not path.startswith("/") or path == "/" or "?" in path or "#" in path:
            raise ValueError("An exact POST login path is required")
        if type(enforce) is not bool or direct_peer is not True:
            raise ValueError("Review the ASGI server peer settings before enabling this guard")
        if not (3 <= threshold <= 100 and 1 <= window <= 600 and 1 <= ttl <= 300):
            raise ValueError("Invalid guard limits")
        if not 1 <= capacity <= 65536:
            raise ValueError("Invalid capacity")
        self.asset = str(ipaddress.ip_address(asset))
        self.app, self.path, self.enforce = app, path, enforce
        self.exclude = tuple(ipaddress.ip_network(c) for c in exclude)
        self.threshold, self.window, self.ttl = threshold, window, ttl
        self.clock, self.capacity, self.on_event = clock, capacity, on_event
        self.failures: dict[str, list[float]] = {}
        self.until: dict[str, float] = {}
        self.lock = threading.Lock()
        self.next_sweep = 0.0
        self.bypassed = self.sink_errors = 0

    def release(self, address: str) -> None:
        """Manual local rollback. This API is never exported by MCP."""
        peer = self._peer(address)
        with self.lock:
            self.until.pop(peer, None)
            self.failures.pop(peer, None)

    @staticmethod
    def _peer(address: str) -> str:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip)

    def _report(self, peer: str, event: str) -> None:
        if self.on_event is None:
            return
        try:
            self.on_event(
                {
                    "source": "guard",
                    "ts": time.time(),
                    "peer": peer,
                    "asset": self.asset,
                    "event": event,
                }
            )
        except Exception:  # noqa: BLE001 - do not break authentication on sink errors
            self.sink_errors += 1
            if self.sink_errors == 1:
                log.warning("LoginGuard telemetry unavailable")

    def _remaining(self, peer: str) -> int:
        with self.lock:
            now = self.clock()
            if now >= self.next_sweep:
                self.next_sweep = now + 1
                self.until = {k: ts for k, ts in self.until.items() if ts > now}
                self.failures = {
                    k: v for k, v in self.failures.items() if v[-1] > now - self.window
                }
            return max(0, math.ceil(self.until.get(peer, 0) - now))

    def _record(self, peer: str, status: int) -> None:
        if status != 401 and not 200 <= status < 300:
            return
        decision = ""
        with self.lock:
            now = self.clock()
            if status != 401:
                self.failures.pop(peer, None)
            elif self.until.get(peer, 0) > now:
                pass
            elif (
                peer not in self.failures and len(self.failures) + len(self.until) >= self.capacity
            ):
                self.bypassed += 1
                decision = "capacity"
            else:
                times = [t for t in self.failures.get(peer, []) if t > now - self.window]
                times.append(now)
                if len(times) >= self.threshold:
                    self.failures.pop(peer, None)
                    if self.enforce:
                        self.until[peer] = now + self.ttl
                        decision = "limited"
                    else:
                        decision = "would_limit"
                else:
                    self.failures[peer] = times
        self._report(peer, "failure" if status == 401 else "success")
        if decision:
            self._report(peer, decision)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != self.path
            or not scope.get("client")
        ):
            await self.app(scope, receive, send)
            return
        try:
            peer = self._peer(scope["client"][0])
        except (ValueError, TypeError):
            self.bypassed += 1
            await self.app(scope, receive, send)
            return
        if any(ipaddress.ip_address(peer) in net for net in self.exclude):
            await self.app(scope, receive, send)
            return
        remaining = self._remaining(peer)
        if self.enforce and remaining:
            self._report(peer, "denied")
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"retry-after", str(remaining).encode()),
                        (b"cache-control", b"no-store"),
                        (b"content-length", b"0"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return

        async def observe(message: Message) -> None:
            if message["type"] == "http.response.start":
                self._record(peer, message["status"])
            await send(message)

        await self.app(scope, receive, observe)
