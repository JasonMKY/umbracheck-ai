"""Exercise the actual ASGI guard and SOC ledger on a disposable loopback service."""

import asyncio
import json
import socket
import tempfile
from contextlib import closing
from pathlib import Path

import httpx
import uvicorn

from umbracheck_ai.guard_http import LoginGuard
from umbracheck_ai.ledger import Ledger


async def run():
    called = []

    async def site(scope, receive, send):
        called.append(scope["path"])
        status = 401 if scope["path"] == "/signin" else 200
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    with (
        tempfile.TemporaryDirectory() as d,
        closing(Ledger(Path(d) / "state", writer=True)) as store,
    ):

        def report(event):
            store.ingest(json.dumps(event).encode())

        guard = LoginGuard(
            site,
            path="/signin",
            asset="127.0.0.1",
            threshold=3,
            ttl=2,
            direct_peer=True,
            enforce=True,
            on_event=report,
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            base = f"http://127.0.0.1:{sock.getsockname()[1]}"
            config = uvicorn.Config(
                guard,
                host="127.0.0.1",
                lifespan="off",
                access_log=False,
                log_level="error",
                proxy_headers=False,
                ws="none",
            )
            service = uvicorn.Server(config)
            task = asyncio.create_task(service.serve(sockets=[sock]))
            try:
                async with asyncio.timeout(10):
                    while not service.started:
                        if task.done():
                            await task
                            raise RuntimeError("Server did not start")
                        await asyncio.sleep(0.01)
                async with httpx.AsyncClient(base_url=base, trust_env=False, timeout=3) as client:
                    codes = [(await client.post("/signin")).status_code for _ in range(3)]
                    denied = await client.post("/signin", headers={"X-Forwarded-For": "192.0.2.88"})
                    health = await client.get("/health")
                    stopped = called.count("/signin") == 3
                    await asyncio.sleep(2.05)
                    resumed = await client.post("/signin")
            finally:
                service.should_exit = True
                await task
        if (
            codes != [401] * 3
            or denied.status_code != 429
            or not stopped
            or health.status_code != 200
            or resumed.status_code != 401
            or called.count("/signin") != 4
            or len(store.hunt(rule="denied")) != 1
            or not store.hunt(rule="limited")
        ):
            raise RuntimeError("Unexpected enforcement outcome")
        return {
            "login_before": codes,
            "limited_request": denied.status_code,
            "withheld_from_app": stopped,
            "health": health.status_code,
            "login_after_expiry": resumed.status_code,
            "records_verified": store.check()["records"],
        }


if __name__ == "__main__":
    print("## UmbraCheck AI · application guard validation\n")
    result = asyncio.run(run())
    print(
        "An isolated loopback app returned three HTTP 401 responses. The guard withheld "
        "the next POST and returned HTTP 429. The health route remained available. "
        "After the two-second test restriction expired, the app received the next POST."
    )
    print("\n```json\n" + json.dumps(result, indent=2) + "\n```")
    print("\nNo firewall changes or external destinations. This is a functional test only.")
