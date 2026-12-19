"""Environment-backed service configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass

CONTAINER_HOST = "0.0.0.0"  # noqa: S104 -- no host port is published.
DEFAULT_ALLOWED_HOSTS = (
    "harmos-research-mcp",
    "harmos-research-mcp:*",
    "localhost",
    "localhost:*",
    "127.0.0.1",
    "127.0.0.1:*",
)
LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _csv(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated process settings; the bearer token is never logged."""

    bearer_token: str
    host: str = CONTAINER_HOST
    port: int = 8080
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    allowed_origins: tuple[str, ...] = ()
    max_body_bytes: int = 1_048_576
    rate_limit_requests: int = 240
    rate_limit_window_seconds: int = 60
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        if len(self.bearer_token) < 32:
            raise ValueError("MCP_BEARER_TOKEN must contain at least 32 characters")
        if not 1 <= self.port <= 65_535:
            raise ValueError("MCP_PORT must be between 1 and 65535")
        if not self.allowed_hosts:
            raise ValueError("MCP_ALLOWED_HOSTS must not be empty")
        if not 1_024 <= self.max_body_bytes <= 16_777_216:
            raise ValueError("MCP_MAX_BODY_BYTES must be between 1024 and 16777216")
        if self.rate_limit_requests < 1 or self.rate_limit_window_seconds < 1:
            raise ValueError("Rate-limit values must be positive")
        if self.log_level not in LOG_LEVELS:
            raise ValueError(f"MCP_LOG_LEVEL must be one of {sorted(LOG_LEVELS)}")

    @classmethod
    def from_env(cls) -> Settings:
        """Load and validate settings from the process environment."""
        return cls(
            bearer_token=os.getenv("MCP_BEARER_TOKEN", ""),
            host=os.getenv("MCP_HOST", CONTAINER_HOST),
            port=int(os.getenv("MCP_PORT", "8080")),
            allowed_hosts=_csv("MCP_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS),
            allowed_origins=_csv("MCP_ALLOWED_ORIGINS", ()),
            max_body_bytes=int(os.getenv("MCP_MAX_BODY_BYTES", "1048576")),
            rate_limit_requests=int(os.getenv("MCP_RATE_LIMIT_REQUESTS", "240")),
            rate_limit_window_seconds=int(os.getenv("MCP_RATE_LIMIT_WINDOW_SECONDS", "60")),
            log_level=os.getenv("MCP_LOG_LEVEL", "INFO").upper(),
        )
