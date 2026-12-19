"""Review fictional agent activity, tool permissions and session outcomes via MCP."""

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


async def query(client: Client, tool: str, **args: str) -> dict[str, Any]:
    result = await client.call_tool(tool, args)
    body: Any = result.structured_content
    if result.is_error or not isinstance(body, dict) or body.get("ok") is not True:
        raise RuntimeError(f"Could not read the fixture with {tool}.")
    return body["data"]


async def review() -> str:
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "umbracheck_ai.cli", "serve"],
    )
    lines = [
        "## UmbraCheck AI · simulated incident review",
        "",
        "### What suggests agent involvement?",
        "",
        (
            "The intrusion case records an MCP process launching a scanner and an unexpected "
            "connection to a model gateway. The scheduled scan shows neither signal. "
            "The evidence cannot identify a particular framework or prove malicious intent."
        ),
        "",
        "### Are the sample MCP permissions appropriate?",
        "",
        (
            "The first example lacks confirmed authentication, combines read and send permissions, "
            "has a broad grant and includes a suspicious description. "
            "The second example triggers none of these checks. Only sample configurations were read."
        ),
        "",
        "### Did access stop?",
        "",
        "An identity provider accepted a revocation at 09:05 UTC. What happened next?",
        "",
        "| Fictional case | Application evidence | MCP result |",
        "| --- | --- | --- |",
    ]
    async with Client(server) as client:
        if client.server_info.name != "UmbraCheck AI":
            raise RuntimeError("Unexpected MCP server identity.")
        runtime = await query(client, "detect_agent_runtime_abuse", case="intrusion")
        control = await query(client, "detect_agent_runtime_abuse", case="scanner")
        signals = {item["id"] for item in runtime["findings"]}
        if signals != {"lineage", "gateway"} or control["findings"]:
            raise RuntimeError("The process evidence changed. Review the example.")
        inventory = (await query(client, "audit_mcp_estate"))["inventory"]
        expected_flags = {
            "remote-auth-unconfirmed",
            "permission-pair",
            "broad-grant",
            "untrusted-description",
        }
        if (
            len(inventory) != 2
            or set(inventory[0]["flags"]) != expected_flags
            or inventory[1]["flags"]
        ):
            raise RuntimeError("The sample MCP permissions changed. Review the example.")
        for case, (expected, observation) in CASES.items():
            verdict = await query(client, "verify_containment", case=case)
            if verdict["outcome"] != expected:
                raise RuntimeError(f"Unexpected result for {case}.")
            # Only known fixture labels are published to a job summary.
            lines.append(f"| `{case}` | {observation} | `{expected}` |")
    lines.extend(
        ["", "A denial describes one observation. Missing records never prove containment."]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    print(asyncio.run(review()))
