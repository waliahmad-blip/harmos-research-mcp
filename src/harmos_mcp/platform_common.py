"""Shared contracts for extensible HARMOS MCP domain packs."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, ValidationError, validate_call

Json = dict[str, Any] | list[Any] | str | int | float | bool | None
Risk = Literal[
    "read_only",
    "deterministic_compute",
    "workspace_write",
    "authorized_active_probe",
    "network_read",
]


class PublicError(ValueError):
    """An expected rejection whose message is safe to return to the caller."""


class StrictModel(BaseModel):
    """Base model rejecting coercions and unknown fields."""

    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    domain: str
    risk: Risk
    mission_safe: bool
    description: str
    handler: Callable[..., dict[str, Any]]


TOOL_REGISTRY: dict[str, ToolSpec] = {}
_SECRET_KEY = re.compile(
    r"(?:token|secret|password|passwd|private.?key|seed.?phrase|mnemonic|authorization|api.?key)",
    re.IGNORECASE,
)
_SECRET_VALUE = re.compile(r"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer\s+\S+|0x[0-9a-fA-F]{64})")


def canonical_json(value: Any) -> str:
    """Return stable UTF-8 JSON used by evidence and idempotency hashes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def redact(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact secret-shaped keys and values before evidence handling."""
    if depth > 12:
        return "[REDACTED_DEPTH]"
    if isinstance(value, dict):
        return {
            str(key): (
                "[REDACTED]"
                if _SECRET_KEY.search(str(key))
                and not isinstance(item, (bool, int, float, type(None)))
                else redact(item, depth=depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, depth=depth + 1) for item in value[:256]]
    if isinstance(value, str):
        if _SECRET_VALUE.search(value):
            return "[REDACTED]"
        return value
    return value


def atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically replace a file without following a final-component symlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PublicError("refusing to replace a symbolic link")
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def register_tool(
    mcp: Any,
    metrics: Any,
    *,
    name: str,
    domain: str,
    risk: Risk = "read_only",
    mission_safe: bool = True,
    description: str = "",
) -> Callable[[Callable[..., dict[str, Any]]], Callable[..., dict[str, Any]]]:
    """Register one typed function with both MCP and the internal mission registry."""
    if name in TOOL_REGISTRY:
        raise RuntimeError(f"duplicate tool registration: {name}")

    def decorator(
        function: Callable[..., dict[str, Any]],
    ) -> Callable[..., dict[str, Any]]:
        validated = validate_call(config=ConfigDict(strict=True))(function)

        @wraps(function)
        def wrapped(*args: Any, **kwargs: Any) -> dict[str, Any]:
            try:
                result = validated(*args, **kwargs)
                if not isinstance(result, dict):
                    raise TypeError("tool result must be an object")
            except ToolError:
                metrics.tool_calls.labels(name, "error").inc()
                raise
            except PublicError as exc:
                metrics.tool_calls.labels(name, "error").inc()
                raise ToolError(f"{name}: {exc}") from exc
            except ValidationError as exc:
                metrics.tool_calls.labels(name, "error").inc()
                raise ToolError(f"{name}: request schema validation failed") from exc
            except (ArithmeticError, TypeError, ValueError) as exc:
                metrics.tool_calls.labels(name, "error").inc()
                raise ToolError(f"{name}: invalid bounded input") from exc
            metrics.tool_calls.labels(name, "success").inc()
            return redact(result)

        wrapped.__name__ = name
        wrapped.__doc__ = description or function.__doc__
        spec = ToolSpec(name, domain, risk, mission_safe, wrapped.__doc__ or "", wrapped)
        TOOL_REGISTRY[name] = spec
        mcp.tool(name=name)(wrapped)
        return wrapped

    return decorator


def call_registered(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Call an expanded tool through the same validation path used by MCP."""
    spec = TOOL_REGISTRY.get(name)
    if spec is None:
        raise PublicError(f"unknown or non-mission tool: {name}")
    if not spec.mission_safe:
        raise PublicError(f"tool requires direct scoped invocation: {name}")
    return spec.handler(**arguments)


def registry_metadata() -> list[dict[str, Any]]:
    return [
        {
            "name": spec.name,
            "domain": spec.domain,
            "risk": spec.risk,
            "mission_safe": spec.mission_safe,
            "description": spec.description.strip().splitlines()[0] if spec.description else "",
        }
        for spec in sorted(TOOL_REGISTRY.values(), key=lambda item: item.name)
    ]
