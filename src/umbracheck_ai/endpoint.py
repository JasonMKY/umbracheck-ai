"""Poll this machine only. No connections, packet capture or file contents."""

import ctypes
import hmac
import stat
import struct
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .ledger import Ledger
from .telemetry import Observation, alias

Listeners = set[tuple[bytes, int]]


def linux_table(path: Path) -> Listeners:
    result: Listeners = set()
    with path.open("rb") as rows:
        next(rows)
        for line in rows:
            fields = line.split()
            if fields[3] == b"0A":
                address, port = fields[1].split(b":")
                result.add((address, int(port, 16)))
    return result


def windows_table(data: bytes, ipv6: bool) -> Listeners:
    # MIB_TCP[6]ROW_OWNER_PID uses 32-bit DWORDs. The port is in network order.
    size, offset, width = (56, 0, 16) if ipv6 else (24, 4, 4)
    if len(data) < 4:
        raise ValueError("short table")
    count = struct.unpack_from("<I", data)[0]
    if len(data) < 4 + count * size:
        raise ValueError("short table")
    result: Listeners = set()
    for i in range(4, 4 + count * size, size):
        addr = bytes(data[i + offset : i + offset + width])
        port = struct.unpack_from("!H", data, i + (20 if ipv6 else 8))[0]
        result.add((addr, port))
    return result


def windows_listeners() -> Listeners:
    # System32 only. TCP_TABLE_OWNER_PID_LISTENER (3) includes no client sockets.
    if sys.platform != "win32":
        raise OSError("Windows required")
    library = ctypes.WinDLL("iphlpapi.dll", winmode=0x800)
    call = library.GetExtendedTcpTable
    result: Listeners = set()
    for family in (2, 23):
        size = ctypes.c_uint32(0)
        for _ in range(4):
            if size.value > 16 * 1024 * 1024:
                raise ValueError("oversize table")
            buf = ctypes.create_string_buffer(size.value) if size.value else None
            status = call(buf, ctypes.byref(size), 0, family, 3, 0)
            if status == 0 and buf is not None:
                result.update(windows_table(buf.raw, family == 23))
                break
            if status != 122:  # ERROR_INSUFFICIENT_BUFFER
                raise OSError("listener table unavailable")
        else:
            raise OSError("listener table changed too quickly")
    return result


def listeners() -> Listeners:
    if sys.platform == "win32":
        return windows_listeners()
    if sys.platform.startswith("linux"):
        result = linux_table(Path("/proc/net/tcp"))
        v6 = Path("/proc/net/tcp6")
        if v6.exists():
            result.update(linux_table(v6))
        return result
    raise OSError("use --file-only with --watch")


def metadata(path: Path | None) -> tuple[int, ...]:
    if path is None:
        return ()
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("regular files only")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode


def watch(
    db: Ledger,
    asset: str,
    interval: int,
    path: Path | None = None,
    file_only: bool = False,
    polls: int = 0,
) -> Iterator[dict[str, Any]]:
    if not 1 <= interval <= 3600 or polls < 0 or (file_only and not path):
        raise ValueError("invalid endpoint options")
    target = alias(db.key, asset)
    peer = hmac.new(db.key, b"local-watch/" + target.encode(), "sha256").hexdigest()[:24]
    previous = set() if file_only else listeners()
    before = metadata(path)
    if path and not before:
        raise ValueError("missing initial file")
    yield {"watching": target, "listeners": len(previous), "file": bool(path), "seconds": interval}
    n = 0
    while not polls or n < polls:
        time.sleep(interval)
        n += 1
        current = set() if file_only else listeners()
        after = metadata(path)
        changes = [("new_listener", port, addr) for addr, port in sorted(current - previous)]
        if after != before:
            changes.append(("file_change", 0, repr((path, before, after)).encode()))
        for kind, port, detail in changes:
            now = time.time()
            payload = repr((target, kind, now, port, detail)).encode()
            e = Observation(
                now,
                "watch",
                kind,
                peer,
                target,
                port,
                "tcp" if port else "other",
                0,
                hmac.new(db.key, payload, "sha256").hexdigest(),
                None,
            )
            yield {"finding": db.store(e)["record"]}
        previous, before = current, after
        if n % 60 == 0 or n == polls:
            yield {"polls": n, "listeners": len(current), "file_present": bool(after)}
