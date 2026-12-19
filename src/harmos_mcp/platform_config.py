"""Configuration, project resolution, scopes, and resource limits for domain packs."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, StrictBool, StrictStr, field_validator

from .platform_common import PublicError, StrictModel

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SNAPSHOT = re.compile(r"^[a-f0-9]{32}$")
_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "node_modules",
    "target",
    "dist",
    "build",
}


def valid_name(value: str, kind: str = "name") -> str:
    if not _NAME.fullmatch(value):
        raise PublicError(f"invalid {kind}")
    return value


def safe_relative(value: str, *, allow_empty: bool = False) -> PurePosixPath:
    if "\x00" in value or "\\" in value:
        raise PublicError("path contains a forbidden character")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise PublicError("path must be a normalized relative path")
    if not path.parts and not allow_empty:
        raise PublicError("path is required")
    return path


class ProjectPolicy(StrictModel):
    root: StrictStr
    enabled: StrictBool = True
    writable: StrictBool = False
    command_profiles: dict[str, list[StrictStr]] = Field(default_factory=dict)
    write_exclude: list[StrictStr] = Field(default_factory=lambda: [".git", ".env", ".env.*"])

    @field_validator("root")
    @classmethod
    def root_is_relative(cls, value: str) -> str:
        safe_relative(value)
        return value


class CyberScope(StrictModel):
    enabled: StrictBool = True
    targets: list[StrictStr] = Field(min_length=1, max_length=64)
    ports: list[int] = Field(default_factory=lambda: [80, 443], max_length=128)
    authorization_ticket_env: StrictStr = Field(min_length=3, max_length=128)
    authorization_reference: StrictStr = Field(min_length=3, max_length=256)
    active: StrictBool = False

    def authorization_ticket(self) -> str:
        """Resolve approval only from the process secret environment."""
        value = os.getenv(self.authorization_ticket_env, "")
        if len(value) < 16:
            raise PublicError("active-scope approval secret is not configured")
        return value

    @field_validator("authorization_ticket_env")
    @classmethod
    def valid_secret_environment_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
            raise ValueError("invalid approval-secret environment name")
        return value

    @field_validator("ports")
    @classmethod
    def valid_ports(cls, value: list[int]) -> list[int]:
        if any(type(port) is not int or not 1 <= port <= 65535 for port in value):
            raise ValueError("invalid port")
        return sorted(set(value))


class RpcEndpoint(StrictModel):
    url: StrictStr
    enabled: StrictBool = True
    chain_id: int | None = Field(default=None, ge=0)
    headers_from_env: dict[str, StrictStr] = Field(default_factory=dict)
    methods: list[StrictStr] = Field(
        default_factory=lambda: [
            "eth_chainId",
            "net_version",
            "eth_blockNumber",
            "eth_gasPrice",
            "eth_syncing",
            "eth_getBalance",
            "eth_getCode",
            "eth_getBlockByHash",
            "eth_getBlockByNumber",
            "eth_getTransactionByHash",
            "eth_getTransactionReceipt",
            "eth_getStorageAt",
            "eth_call",
            "eth_estimateGas",
        ]
    )

    @field_validator("url")
    @classmethod
    def http_only(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("RPC endpoint must be an HTTP(S) URL")
        if parsed.query or parsed.fragment:
            raise ValueError("RPC query strings and fragments are not accepted")
        return value


class PlatformConfig(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    workspace_root: StrictStr = "/workspaces"
    state_root: StrictStr = "/state"
    auto_discover_projects: StrictBool = True
    max_file_bytes: int = Field(default=1_048_576, ge=1, le=10_485_760)
    max_patch_bytes: int = Field(default=1_048_576, ge=1, le=4_194_304)
    max_search_files: int = Field(default=3_000, ge=1, le=20_000)
    max_output_bytes: int = Field(default=262_144, ge=1_024, le=2_000_000)
    max_command_seconds: int = Field(default=120, ge=1, le=900)
    max_snapshot_files: int = Field(default=256, ge=1, le=2_000)
    max_snapshot_total_bytes: int = Field(default=16_777_216, ge=1, le=134_217_728)
    projects: dict[str, ProjectPolicy] = Field(default_factory=dict)
    cyber_scopes: dict[str, CyberScope] = Field(default_factory=dict)
    rpc_endpoints: dict[str, RpcEndpoint] = Field(default_factory=dict)
    knowledge_path: StrictStr = "config/knowledge-packs.json"
    evaluation_path: StrictStr = "config/evaluation-packs.json"
    poseidon2_binary: StrictStr = "/usr/local/bin/harmos-poseidon2"

    @classmethod
    def load(cls, config_path: str | None = None) -> PlatformConfig:
        default = Path(__file__).resolve().parents[2] / "config" / "platform.json"
        path = Path(config_path or os.getenv("MCP_PLATFORM_CONFIG", str(default)))
        data = json.loads(path.read_text(encoding="utf-8"))
        config = cls.model_validate(data)
        if root := os.getenv("MCP_WORKSPACE_ROOT"):
            config = config.model_copy(update={"workspace_root": root})
        if root := os.getenv("MCP_STATE_ROOT"):
            config = config.model_copy(update={"state_root": root})
        return config

    def project_names(self) -> list[str]:
        names = {name for name, policy in self.projects.items() if policy.enabled}
        root = Path(self.workspace_root)
        if self.auto_discover_projects and root.is_dir():
            try:
                names.update(
                    item.name
                    for item in root.iterdir()
                    if item.is_dir() and not item.is_symlink() and _NAME.fullmatch(item.name)
                )
            except OSError as exc:
                raise PublicError("workspace root is not readable") from exc
        names.update(self.projects)
        return sorted(name for name in names if _NAME.fullmatch(name))

    def project_policy(self, name: str) -> ProjectPolicy:
        valid_name(name, "project name")
        if name in self.projects:
            policy = self.projects[name]
            if not policy.enabled:
                raise PublicError("project is disabled")
            return policy
        if not self.auto_discover_projects:
            raise PublicError("project is not registered")
        return ProjectPolicy(root=name)

    def project_root(self, name: str) -> Path:
        policy = self.project_policy(name)
        workspace = Path(self.workspace_root).resolve(strict=True)
        root = (workspace / Path(*PurePosixPath(policy.root).parts)).resolve(strict=True)
        if not root.is_relative_to(workspace) or not root.is_dir():
            raise PublicError("project root escapes the workspace or is unavailable")
        return root

    def resolve_path(self, project: str, relative: str, *, for_write: bool = False) -> Path:
        path = safe_relative(relative)
        root = self.project_root(project)
        if for_write:
            policy = self.project_policy(project)
            if not policy.writable:
                raise PublicError("project is not writable through MCP")
            if path.parts[0] == ".git" or any(
                path.match(pattern) for pattern in policy.write_exclude
            ):
                raise PublicError("project policy excludes this write path")
        candidate = root.joinpath(*path.parts)
        parent = candidate.parent.resolve(strict=True)
        if not parent.is_relative_to(root):
            raise PublicError("path escapes the project root")
        if candidate.exists():
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(root) or candidate.is_symlink():
                raise PublicError("symbolic-link paths are not accepted")
            return resolved
        if not for_write:
            raise PublicError("file does not exist")
        return candidate

    def iter_project_files(self, project: str, relative: str = "") -> list[Path]:
        root = self.project_root(project)
        start = root if not relative else self.resolve_path(project, relative)
        if start.is_file():
            return [start]
        found: list[Path] = []
        for directory, dirnames, filenames in os.walk(start, followlinks=False):
            current = Path(directory)
            if not current.resolve().is_relative_to(root):
                continue
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in _IGNORED_DIRECTORIES and not (current / name).is_symlink()
            )
            for filename in sorted(filenames):
                path = current / filename
                if path.is_symlink() or not path.is_file():
                    continue
                found.append(path)
                if len(found) >= self.max_search_files:
                    return found
        return found

    def scope(self, name: str) -> CyberScope:
        valid_name(name, "scope name")
        try:
            scope = self.cyber_scopes[name]
        except KeyError as exc:
            raise PublicError("unknown cybersecurity scope") from exc
        if not scope.enabled:
            raise PublicError("cybersecurity scope is disabled")
        return scope

    def endpoint(self, name: str) -> RpcEndpoint:
        valid_name(name, "RPC endpoint name")
        try:
            endpoint = self.rpc_endpoints[name]
        except KeyError as exc:
            raise PublicError("unknown Web3 RPC endpoint") from exc
        if not endpoint.enabled:
            raise PublicError("Web3 RPC endpoint is disabled")
        return endpoint

    def snapshot_path(self, project: str, snapshot_id: str) -> Path:
        valid_name(project, "project name")
        if not _SNAPSHOT.fullmatch(snapshot_id):
            raise PublicError("invalid snapshot identifier")
        root = Path(self.state_root).resolve()
        path = (root / "snapshots" / project / f"{snapshot_id}.json").resolve()
        if not path.is_relative_to(root):
            raise PublicError("snapshot path escapes state storage")
        return path

    def mission_path(self, mission_id: str) -> Path:
        if not _SNAPSHOT.fullmatch(mission_id):
            raise PublicError("invalid mission identifier")
        root = Path(self.state_root).resolve()
        path = (root / "missions" / f"{mission_id}.json").resolve()
        if not path.is_relative_to(root):
            raise PublicError("mission path escapes state storage")
        return path

    @staticmethod
    def target_matches(scope: CyberScope, target: str) -> bool:
        """Check a literal target before DNS resolution; CIDR and exact hosts are supported."""
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            address = None
        for allowed in scope.targets:
            if allowed == target:
                return True
            try:
                network = ipaddress.ip_network(allowed, strict=False)
            except ValueError:
                continue
            if address is not None and address in network:
                return True
        return False


def config_from_dict(value: dict[str, Any]) -> PlatformConfig:
    return PlatformConfig.model_validate(value)
