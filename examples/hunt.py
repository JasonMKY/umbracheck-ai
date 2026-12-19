"""Test streaming, baseline learning and read-only MCP review with fictional records."""

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


def flow(n, sent):
    return (
        json.dumps(
            {
                "ts": 1740000000 + n,
                "id.orig_h": "192.0.2.21",
                "id.resp_h": "198.51.100.8",
                "id.resp_p": 443,
                "proto": "tcp",
                "orig_bytes": sent,
                "resp_bytes": 1900 + n,
            }
        )
        + "\n"
    ).encode()


async def run(root):
    args = [sys.executable, "-m", "umbracheck_ai.cli", "ops", "--state", str(root)]
    pipe = asyncio.subprocess.PIPE
    learn = await asyncio.create_subprocess_exec(
        *args, "train", "--reviewed", stdin=pipe, stdout=pipe
    )
    out, _ = await learn.communicate(b"".join(flow(i, 970 + i * 2) for i in range(40)))
    if learn.returncode != 0 or json.loads(out)["summary"] != {"stored": 40}:
        raise RuntimeError("Training failed")
    watch = await asyncio.create_subprocess_exec(*args, "monitor", stdin=pipe, stdout=pipe)
    try:
        watch.stdin.write(flow(41, 1012) + flow(42, 3000000))
        await watch.stdin.drain()
        first = json.loads(await asyncio.wait_for(watch.stdout.readline(), 15))["finding"]
        if first["rules"] != ["volume_outlier"] or first["seq"] != 42:
            raise RuntimeError("Incorrect anomaly or benign control")
        async with Client(
            StdioServerParameters(command=args[0], args=[*args[1:], "serve"])
        ) as client:
            incident = await client.call_tool("review_incident", {"seq": 42})
            finding = incident.structured_content["finding"]
            if finding["digest"] != first["digest"] or watch.returncode is not None:
                raise RuntimeError("Could not verify live evidence")
        watch.stdin.close()
        if await asyncio.wait_for(watch.wait(), 10) != 0:
            raise RuntimeError("Monitor failed")
    finally:
        if watch.returncode is None:
            watch.kill()
            await watch.wait()
    print("## UmbraCheck AI · streaming check\n")
    print(
        "Trained on 40 fictional connections. The held-out routine transfer raised no finding. "
        "The unusual transfer raised a volume_outlier finding. A separate MCP client verified "
        "the finding while the input stream stayed open. This example measures behavior, "
        "not accuracy on customer traffic."
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(run(Path(folder) / "sensor"))
