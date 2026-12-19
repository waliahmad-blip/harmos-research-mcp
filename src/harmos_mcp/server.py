"""MCP server factory and read-only foundation tools."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from . import __version__
from .config import Settings
from .fri_zk import register_fri_zk_tools
from .observability import Metrics, OperationalMiddleware
from .platform import register_platform_tools
from .pqc import register_pqc_tools
from .security import BearerAuthMiddleware, FixedWindowRateLimitMiddleware

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "config" / "tool-manifest.json"
DECIMAL_INTEGER = re.compile(r"^[+-]?\d+$")
MAX_DECIMAL_DIGITS = 1_024


def _load_manifest() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "1.0":
        raise RuntimeError("Unsupported tool-manifest schema")
    return manifest


def create_server(settings: Settings, metrics: Metrics | None = None) -> MCPServer:
    """Build a server with explicit read-only tools and deterministic outputs."""
    del settings
    metrics = metrics or Metrics.create()
    manifest = _load_manifest()
    mcp = MCPServer(
        "harmos-research-mcp",
        version=__version__,
        instructions=(
            "Use domain tools within their declared scopes and evidence boundaries. "
            "Workspace writes are policy-controlled; active cybersecurity requires an "
            "approved local scope; Web3 is keyless and read-only. No arbitrary shell, "
            "seed-phrase, private-key, payment, live-trading, or clinical-authority tool exists."
        ),
    )

    @mcp.tool()
    def research_status() -> dict[str, object]:
        """Return enabled capabilities and pending PQC, ZK and cybersecurity adapters."""
        metrics.tool_calls.labels("research_status", "success").inc()
        return {
            "service": "harmos-research-mcp",
            "version": __version__,
            "execution_policy": manifest["execution_policy"],
            "tools": manifest["tools"],
            "planned_domains": manifest["planned_domains"],
        }

    register_pqc_tools(mcp, metrics)
    register_fri_zk_tools(mcp, metrics)
    register_platform_tools(mcp, metrics)

    @mcp.tool()
    def math_mod_inverse(value: str, modulus: str) -> dict[str, str | bool]:
        """Compute a modular inverse from decimal strings; modulus must exceed one."""
        try:
            if not DECIMAL_INTEGER.fullmatch(value) or not DECIMAL_INTEGER.fullmatch(modulus):
                raise ToolError("value and modulus must be base-10 integer strings")
            if len(value.lstrip("+-")) > MAX_DECIMAL_DIGITS:
                raise ToolError("value exceeds the 1024-digit safety limit")
            if len(modulus.lstrip("+-")) > MAX_DECIMAL_DIGITS:
                raise ToolError("modulus exceeds the 1024-digit safety limit")
            integer = int(value)
            mod = int(modulus)
            if mod <= 1:
                raise ToolError("modulus must be greater than one")
            if math.gcd(integer, mod) != 1:
                raise ToolError("value is not invertible modulo this modulus")
            inverse = pow(integer, -1, mod)
        except ToolError:
            metrics.tool_calls.labels("math_mod_inverse", "error").inc()
            raise

        metrics.tool_calls.labels("math_mod_inverse", "success").inc()
        return {
            "inverse": str(inverse),
            "modulus": str(mod),
            "verified": (integer * inverse) % mod == 1,
        }

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> Response:
        del request
        return JSONResponse({"status": "ok", "version": __version__})

    @mcp.custom_route("/readyz", methods=["GET"])
    async def readyz(request: Request) -> Response:
        del request
        return JSONResponse(
            {
                "status": "ready",
                "manifest_schema": manifest["schema_version"],
                "enabled_tools": len(manifest["tools"]),
            }
        )

    @mcp.custom_route("/metrics", methods=["GET"])
    async def metrics_route(request: Request) -> Response:
        del request
        body, content_type = metrics.render()
        return Response(body, media_type=content_type)

    return mcp


def create_app(settings: Settings) -> ASGIApp:
    """Build the production ASGI stack with transport and application controls."""
    metrics = Metrics.create()
    mcp = create_server(settings, metrics)
    transport_security = TransportSecuritySettings(
        allowed_hosts=list(settings.allowed_hosts),
        allowed_origins=list(settings.allowed_origins),
    )
    mcp_app = mcp.streamable_http_app(
        stateless_http=True,
        max_request_body_size=settings.max_body_bytes,
        transport_security=transport_security,
    )
    app: ASGIApp = BearerAuthMiddleware(mcp_app, settings.bearer_token)
    app = FixedWindowRateLimitMiddleware(
        app,
        limit=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    return OperationalMiddleware(app, metrics)
