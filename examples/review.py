"""Read four scope decisions through a real, local MCP subprocess."""

import asyncio
import sys
from typing import Any

from mcp import Client, StdioServerParameters

CASES = {
    "intrusion": ("continued", "The app accepted the same session after revocation."),
    "denied": ("denied_for_observation", "The app denied one later request."),
    "gap": ("insufficient_evidence", "The app recorded no later result."),
    "unrelated": ("insufficient_evidence", "A denial referred to a different session."),
}


async def review() -> str:
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "containcheck.cli", "serve"],
    )
    lines = [
        "## ContainCheck · synthetic session review",
        "",
        "An identity provider accepted a revocation at 09:05 UTC. What happened next?",
        "",
        "| Fictional case | Application evidence | MCP result |",
        "| --- | --- | --- |",
    ]
    async with Client(server) as client:
        for case, (expected, observation) in CASES.items():
            result = await client.call_tool("verify_containment", {"case": case})
            body: Any = result.structured_content
            if result.is_error or not isinstance(body, dict) or body.get("ok") is not True:
                raise RuntimeError("The server could not review the fixture.")
            if body["data"]["outcome"] != expected:
                raise RuntimeError(f"Unexpected result for {case}.")
            # Only known fixture labels are published to a job summary.
            lines.append(f"| `{case}` | {observation} | `{expected}` |")
    lines.extend(
        ["", "A denial describes one observation. Missing records never prove containment."]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    print(asyncio.run(review()))
