"""Single entry point for installable HARMOS MCP domain packs."""

from __future__ import annotations

from typing import Any

from .cyber_web3_tools import register_cyber_web3_tools
from .dev_tools import register_dev_tools
from .math_zk_tools import register_math_zk_tools
from .mission_tools import register_mission_tools
from .platform_common import TOOL_REGISTRY
from .platform_config import PlatformConfig
from .science_finance_tools import register_science_finance_tools


def register_platform_tools(
    mcp: Any,
    metrics: Any,
    config: PlatformConfig | None = None,
) -> PlatformConfig:
    """Register every expanded pack once while preserving existing PQC/FRI tools."""
    resolved = config or PlatformConfig.load()
    # One production MCP registry exists per process; tests may rebuild factories sequentially.
    TOOL_REGISTRY.clear()
    register_dev_tools(mcp, metrics, resolved)
    register_math_zk_tools(mcp, metrics, resolved)
    register_science_finance_tools(mcp, metrics)
    register_cyber_web3_tools(mcp, metrics, resolved)
    register_mission_tools(mcp, metrics, resolved)
    return resolved
