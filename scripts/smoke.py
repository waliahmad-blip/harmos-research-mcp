"""Authenticated end-to-end MCP smoke test; never prints credentials or secrets."""

import asyncio
import json
import os

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

EXPECTED_TOOLS = [
    "math_mod_inverse",
    "pqc_capabilities",
    "pqc_kem_self_test",
    "pqc_signature_self_test",
    "research_status",
]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def main() -> None:
    url = os.getenv("MCP_URL", "http://127.0.0.1:8080/mcp")
    token = os.environ["MCP_BEARER_TOKEN"]
    base_url = url.removesuffix("/mcp")

    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {token}"},
        timeout=httpx2.Timeout(30.0, read=300.0),
    ) as http_client:
        health = await http_client.get(f"{base_url}/healthz")
        health.raise_for_status()

        transport = streamable_http_client(url, http_client=http_client)
        async with Client(transport, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = sorted(tool.name for tool in tools.tools)
            require(names == EXPECTED_TOOLS, f"unexpected tools: {names}")

            inverse = await client.call_tool("math_mod_inverse", {"value": "3", "modulus": "11"})
            require(not inverse.is_error, "math_mod_inverse returned an error")
            require(inverse.structured_content["inverse"] == "4", "incorrect inverse")

            kem = await client.call_tool("pqc_kem_self_test", {})
            require(not kem.is_error, "PQC KEM self-test returned an error")
            require(kem.structured_content["passed"] is True, "PQC KEM self-test failed")

            signature = await client.call_tool(
                "pqc_signature_self_test", {"message": "HARMOS native MCP PQC"}
            )
            require(not signature.is_error, "PQC signature self-test returned an error")
            require(
                signature.structured_content["passed"] is True,
                "PQC signature self-test failed",
            )

            status = await client.call_tool("research_status", {})
            require(not status.is_error, "research_status returned an error")

    print(
        json.dumps(
            {
                "health": health.json(),
                "tools": names,
                "math_mod_inverse": inverse.structured_content,
                "pqc_kem": kem.structured_content,
                "pqc_signature": signature.structured_content,
                "smoke": "PASS",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())
