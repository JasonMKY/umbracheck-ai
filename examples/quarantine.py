"""Refuse a single loopback peer on a disposable TCP service, then release it."""

import asyncio

from umbracheck_ai.quarantine import PeerQuarantine


async def exercise(enforce: bool) -> None:
    peer = "127.0.0.1"
    gate = PeerQuarantine(eligible=(peer,), direct_peer=True, enforce=enforce, max_seconds=30)

    async def hello(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"ok")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async with await asyncio.start_server(gate.wrap(hello), peer, 0) as server:
        port = server.sockets[0].getsockname()[1]

        async def request() -> bytes:
            reader, writer = await asyncio.open_connection(peer, port)
            try:
                return await asyncio.wait_for(reader.read(2), 3)
            finally:
                writer.close()
                await writer.wait_closed()

        if await request() != b"ok":
            raise RuntimeError("control request failed")
        gate.hold(peer, 30, approved=enforce)
        try:
            result = await request()
            if enforce and (result or gate.refused != 1):
                raise RuntimeError("TCP handler reached")
            if not enforce and (result != b"ok" or gate.would_refuse != 1):
                raise RuntimeError("unexpected observation behavior")
        finally:
            gate.release(peer)
        if await request() != b"ok":
            raise RuntimeError("release failed")


if __name__ == "__main__":
    asyncio.run(exercise(False))
    asyncio.run(exercise(True))
    print("## UmbraCheck AI · service quarantine\n")
    print(
        "The loopback handler ran in observation mode. During the approved hold the service "
        "closed the new connection before the handler ran. After release it answered again."
    )
