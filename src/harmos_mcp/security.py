"""Small ASGI security middleware with no credential logging."""

from __future__ import annotations

import hmac
import threading
import time

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


def _is_mcp_path(path: str) -> bool:
    return path == "/mcp" or path.startswith("/mcp/")


class BearerAuthMiddleware:
    """Require a static bearer credential only on the MCP endpoint."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_mcp_path(scope["path"]):
            await self.app(scope, receive, send)
            return

        authorization = Headers(scope=scope).get("Authorization", "")
        scheme, separator, presented = authorization.partition(" ")
        valid = (
            separator == " "
            and scheme.lower() == "bearer"
            and bool(presented)
            and hmac.compare_digest(presented, self.token)
        )
        if not valid:
            response = JSONResponse(
                {"error": "invalid_token", "error_description": "Authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


class FixedWindowRateLimitMiddleware:
    """Bound MCP request frequency per client address; state stays in one worker."""

    def __init__(self, app: ASGIApp, limit: int, window_seconds: int) -> None:
        self.app = app
        self.limit = limit
        self.window_seconds = window_seconds
        self.buckets: dict[str, tuple[int, int]] = {}
        self.lock = threading.Lock()

    def _allow(self, client: str) -> tuple[bool, int]:
        now = time.monotonic()
        window = int(now // self.window_seconds)
        with self.lock:
            if len(self.buckets) > 1_024:
                self.buckets = {k: v for k, v in self.buckets.items() if v[0] >= window - 1}
            bucket_window, count = self.buckets.get(client, (window, 0))
            if bucket_window != window:
                count = 0
            if count >= self.limit:
                retry_after = max(1, int(self.window_seconds - (now % self.window_seconds)))
                return False, retry_after
            self.buckets[client] = (window, count + 1)
        return True, 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_mcp_path(scope["path"]):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        key = client[0] if client else "unknown"
        allowed, retry_after = self._allow(key)
        if not allowed:
            response = JSONResponse(
                {"error": "rate_limit_exceeded"},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
