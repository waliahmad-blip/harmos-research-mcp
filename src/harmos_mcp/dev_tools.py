"""Cross-project development, Git, SRE, integrity, and rollback tools."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, StrictBool

from .platform_common import (
    PublicError,
    atomic_write,
    canonical_json,
    redact,
    register_tool,
    sha256_bytes,
)
from .platform_config import PlatformConfig, safe_relative, valid_name

Project = Annotated[str, Field(min_length=1, max_length=64)]
RelativePath = Annotated[str, Field(max_length=1_024)]
SmallInt = Annotated[int, Field(strict=True, ge=1, le=1_000)]
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_GIT_REF = re.compile(r"^[A-Za-z0-9_./@{}~^:+_-]{1,128}$")
_SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,255}\b"),
    "bearer_token": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    "assigned_secret": re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"
    ),
    "evm_private_key": re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
}


def _bounded_text(data: bytes, limit: int) -> tuple[str, bool]:
    truncated = len(data) > limit
    return data[:limit].decode("utf-8", errors="replace"), truncated


def _execute(
    argv: list[str],
    *,
    cwd: Path,
    timeout: int,
    output_limit: int,
) -> dict[str, Any]:
    """Execute a fixed argv without a shell, inherited secrets, or unbounded output."""
    if not argv or any("\x00" in item for item in argv):
        raise PublicError("invalid executable profile")
    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(cwd),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_OPTIONAL_LOCKS": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            process = subprocess.Popen(  # noqa: S603
                argv,
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise PublicError(f"required executable is unavailable: {argv[0]}") from exc
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise PublicError(f"execution exceeded the {timeout}-second limit") from None
        stdout_size = stdout.seek(0, os.SEEK_END)
        stderr_size = stderr.seek(0, os.SEEK_END)
        stdout.seek(0)
        stderr.seek(0)
        out, out_truncated = _bounded_text(stdout.read(output_limit + 1), output_limit)
        err, err_truncated = _bounded_text(stderr.read(output_limit + 1), output_limit)
        return {
            "exit_code": process.returncode,
            "stdout": out,
            "stderr": err,
            "stdout_truncated": out_truncated or stdout_size > output_limit,
            "stderr_truncated": err_truncated or stderr_size > output_limit,
        }


def _git(root: Path, arguments: list[str], timeout: int, output_limit: int) -> dict[str, Any]:
    argv = [
        "git",
        "-c",
        f"safe.directory={root}",
        "-c",
        "core.pager=cat",
        "-c",
        "diff.external=",
        "-C",
        str(root),
        *arguments,
    ]
    return _execute(argv, cwd=root, timeout=timeout, output_limit=output_limit)


def _git_apply(
    root: Path,
    patch: bytes,
    *,
    check_only: bool,
    timeout: int,
    output_limit: int,
) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(prefix="harmos-mcp-patch-") as handle:
        handle.write(patch)
        handle.flush()
        arguments = ["apply", "--whitespace=nowarn", "--recount"]
        if check_only:
            arguments.append("--check")
        arguments.extend(["--", handle.name])
        return _git(root, arguments, timeout, output_limit)


def _sha256_file(path: Path, max_bytes: int) -> str:
    if path.stat().st_size > max_bytes:
        raise PublicError("file exceeds the configured size limit")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65_536), b""):
            digest.update(block)
    return digest.hexdigest()


def register_dev_tools(mcp: Any, metrics: Any, config: PlatformConfig) -> None:
    """Register generic project tools; all paths and commands remain configuration-driven."""

    def tool(name: str, risk: str = "read_only", mission_safe: bool = True) -> Any:
        return register_tool(
            mcp,
            metrics,
            name=name,
            domain="development_sre",
            risk=risk,  # type: ignore[arg-type]
            mission_safe=mission_safe,
        )

    @tool("dev_capabilities", mission_safe=False)
    def dev_capabilities() -> dict[str, Any]:
        """Report real workspace, executable, write, snapshot, and runner capabilities."""
        root = Path(config.workspace_root)
        return {
            "workspace_root_mounted": root.is_dir(),
            "state_root_mounted": Path(config.state_root).is_dir(),
            "registered_projects": sorted(config.projects),
            "auto_discover_projects": config.auto_discover_projects,
            "executables": {
                name: shutil.which(name) is not None
                for name in ("git", "python", "uv", "node", "cargo")
            },
            "write_policy": "per_project_atomic_expected_sha256",
            "command_policy": "fixed_argv_profiles_no_shell_no_inherited_secrets",
            "max_file_bytes": config.max_file_bytes,
            "max_snapshot_total_bytes": config.max_snapshot_total_bytes,
            "sandbox_claim": "scoped_container_runner_not_a_general_security_vm",
        }

    @tool("dev_project_list")
    def dev_project_list() -> dict[str, Any]:
        """List configured and auto-discovered projects without reading their contents."""
        projects = []
        for name in config.project_names():
            try:
                policy = config.project_policy(name)
                config.project_root(name)
                available = True
            except (OSError, PublicError):
                policy = config.project_policy(name)
                available = False
            projects.append(
                {
                    "name": name,
                    "root": policy.root,
                    "available": available,
                    "writable": policy.writable,
                    "command_profiles": sorted(policy.command_profiles),
                }
            )
        return {"projects": projects, "count": len(projects)}

    @tool("dev_file_tree")
    def dev_file_tree(
        project: Project,
        path: RelativePath = "",
        max_entries: SmallInt = 300,
    ) -> dict[str, Any]:
        """Return a bounded file tree for any registered project."""
        root = config.project_root(project)
        files = config.iter_project_files(project, path)
        entries = [str(item.relative_to(root).as_posix()) for item in files[:max_entries]]
        return {
            "project": project,
            "path": path,
            "entries": entries,
            "returned": len(entries),
            "truncated": len(files) > max_entries,
            "scan_limit_reached": len(files) >= config.max_search_files,
        }

    @tool("dev_read_file")
    def dev_read_file(
        project: Project,
        path: RelativePath,
        line_start: SmallInt = 1,
        line_end: SmallInt = 400,
    ) -> dict[str, Any]:
        """Read a bounded UTF-8 text file range with a concurrency hash."""
        if line_end < line_start:
            raise PublicError("line_end must not precede line_start")
        if line_end - line_start > 2_000:
            raise PublicError("at most 2001 lines may be read at once")
        file_path = config.resolve_path(project, path)
        if not file_path.is_file():
            raise PublicError("path is not a regular file")
        data = file_path.read_bytes()
        if len(data) > config.max_file_bytes:
            raise PublicError("file exceeds the configured read limit")
        if b"\x00" in data:
            raise PublicError("binary files are not returned as text")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PublicError("file is not valid UTF-8") from exc
        lines = text.splitlines(keepends=True)
        selected = "".join(lines[line_start - 1 : line_end])
        return {
            "project": project,
            "path": path,
            "content": selected,
            "sha256": sha256_bytes(data),
            "size_bytes": len(data),
            "total_lines": len(lines),
            "line_start": line_start,
            "line_end": min(line_end, len(lines)),
            "truncated_by_range": line_end < len(lines),
        }

    @tool("dev_search_files")
    def dev_search_files(
        project: Project,
        query: Annotated[str, Field(min_length=1, max_length=256)],
        path: RelativePath = "",
        glob_pattern: RelativePath = "*",
        ignore_case: StrictBool = True,
        max_results: SmallInt = 100,
    ) -> dict[str, Any]:
        """Search literal text across bounded project files without regex execution."""
        safe_relative(glob_pattern)
        needle = query.casefold() if ignore_case else query
        root = config.project_root(project)
        matches = []
        scanned = 0
        for file_path in config.iter_project_files(project, path):
            if not fnmatch.fnmatch(file_path.name, glob_pattern) and not fnmatch.fnmatch(
                str(file_path.relative_to(root)), glob_pattern
            ):
                continue
            try:
                if file_path.stat().st_size > config.max_file_bytes:
                    continue
                data = file_path.read_bytes()
                if b"\x00" in data:
                    continue
                text = data.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            scanned += 1
            for line_number, line in enumerate(text.splitlines(), 1):
                haystack = line.casefold() if ignore_case else line
                if needle in haystack:
                    matches.append(
                        {
                            "path": str(file_path.relative_to(root)),
                            "line": line_number,
                            "text": line[:1_000],
                        }
                    )
                    if len(matches) >= max_results:
                        return {
                            "matches": redact(matches),
                            "files_scanned": scanned,
                            "truncated": True,
                        }
        return {
            "matches": redact(matches),
            "files_scanned": scanned,
            "truncated": False,
        }

    @tool("dev_git_status", mission_safe=False)
    def dev_git_status(project: Project) -> dict[str, Any]:
        """Return non-mutating Git status with pagers and optional locks disabled."""
        root = config.project_root(project)
        result = _git(root, ["status", "--short", "--branch"], 20, config.max_output_bytes)
        return {"project": project, **result, "passed": result["exit_code"] == 0}

    @tool("dev_git_log", mission_safe=False)
    def dev_git_log(
        project: Project, limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 20
    ) -> dict[str, Any]:
        """Return bounded Git history in a stable, parseable record format."""
        root = config.project_root(project)
        fmt = "%H%x00%h%x00%an%x00%aI%x00%s"
        result = _git(
            root,
            ["log", f"--max-count={limit}", f"--format={fmt}", "--no-show-signature"],
            20,
            config.max_output_bytes,
        )
        records = []
        for line in result["stdout"].splitlines():
            parts = line.split("\x00")
            if len(parts) == 5:
                records.append(
                    dict(zip(("commit", "short", "author", "date", "subject"), parts, strict=False))
                )
        return {
            "project": project,
            "commits": records,
            "exit_code": result["exit_code"],
        }

    @tool("dev_git_diff", mission_safe=False)
    def dev_git_diff(
        project: Project,
        ref: Annotated[str, Field(max_length=128)] = "",
        path: RelativePath = "",
    ) -> dict[str, Any]:
        """Return a bounded Git diff without external diff drivers or text conversion."""
        if ref and (not _GIT_REF.fullmatch(ref) or ref.startswith("-")):
            raise PublicError("invalid Git reference")
        root = config.project_root(project)
        arguments = ["diff", "--no-ext-diff", "--no-textconv", "--binary"]
        if ref:
            arguments.append(ref)
        arguments.append("--")
        if path:
            safe_relative(path)
            arguments.append(path)
        result = _git(root, arguments, 30, config.max_output_bytes)
        return {
            "project": project,
            "ref": ref,
            "path": path,
            "diff": result["stdout"],
            "diff_sha256": sha256_bytes(result["stdout"].encode()),
            "truncated": result["stdout_truncated"],
            "exit_code": result["exit_code"],
        }

    @tool("dev_write_file", risk="workspace_write", mission_safe=False)
    def dev_write_file(
        project: Project,
        path: RelativePath,
        content: Annotated[str, Field(max_length=1_048_576)],
        expected_sha256: Annotated[str, Field(max_length=64)] = "",
        create: StrictBool = False,
    ) -> dict[str, Any]:
        """Atomically write UTF-8 text using an expected-hash optimistic concurrency check."""
        if expected_sha256 and not _SHA256.fullmatch(expected_sha256):
            raise PublicError("expected_sha256 must be lowercase SHA-256")
        file_path = config.resolve_path(project, path, for_write=True)
        exists = file_path.exists()
        if create and exists:
            raise PublicError("create-only write refused an existing file")
        if not create and not exists:
            raise PublicError("existing-file write requires create=false and an existing file")
        if exists:
            actual = _sha256_file(file_path, config.max_file_bytes)
            if not expected_sha256 or actual != expected_sha256:
                raise PublicError("expected file hash does not match; no write occurred")
            mode = stat.S_IMODE(file_path.stat().st_mode)
            previous_sha256 = actual
        else:
            if expected_sha256:
                raise PublicError("a new file cannot have an expected existing hash")
            mode = 0o644
            previous_sha256 = ""
        data = content.encode("utf-8")
        if len(data) > config.max_file_bytes:
            raise PublicError("content exceeds the configured write limit")
        atomic_write(file_path, data, mode=mode)
        return {
            "project": project,
            "path": path,
            "written": True,
            "bytes": len(data),
            "previous_sha256": previous_sha256,
            "sha256": sha256_bytes(data),
        }

    @tool("dev_apply_patch", risk="workspace_write", mission_safe=False)
    def dev_apply_patch(
        project: Project,
        patch: Annotated[str, Field(min_length=1, max_length=1_048_576)],
        expected_head: Annotated[str, Field(min_length=40, max_length=64)],
        check_only: StrictBool = True,
    ) -> dict[str, Any]:
        """Check or apply a unified Git patch after pinning the exact current HEAD."""
        if not re.fullmatch(r"[a-f0-9]{40,64}", expected_head):
            raise PublicError("expected_head must be a lowercase full Git object ID")
        root = config.project_root(project)
        if not check_only and not config.project_policy(project).writable:
            raise PublicError("project is not writable through MCP")
        head = _git(root, ["rev-parse", "HEAD"], 10, 4_096)
        if head["exit_code"] != 0 or head["stdout"].strip() != expected_head:
            raise PublicError("Git HEAD changed or does not match; patch was not applied")
        patch_bytes = patch.encode("utf-8")
        if len(patch_bytes) > config.max_patch_bytes:
            raise PublicError("patch exceeds the configured limit")
        checked = _git_apply(
            root,
            patch_bytes,
            check_only=True,
            timeout=30,
            output_limit=config.max_output_bytes,
        )
        if checked["exit_code"] != 0:
            return {
                "applied": False,
                "check_passed": False,
                "diagnostic": checked["stderr"],
            }
        if check_only:
            return {
                "applied": False,
                "check_passed": True,
                "expected_head": expected_head,
            }
        applied = _git_apply(
            root,
            patch_bytes,
            check_only=False,
            timeout=30,
            output_limit=config.max_output_bytes,
        )
        new_head = _git(root, ["rev-parse", "HEAD"], 10, 4_096)["stdout"].strip()
        diff = _git(root, ["diff", "--no-ext-diff", "--binary", expected_head, "--"], 30, 65_536)
        return {
            "applied": applied["exit_code"] == 0,
            "check_passed": True,
            "expected_head": expected_head,
            "new_head": new_head,
            "diff_sha256": sha256_bytes(diff["stdout"].encode()),
            "diagnostic": applied["stderr"],
        }

    @tool("dev_run_check", mission_safe=False)
    def dev_run_check(
        project: Project,
        profile: Project,
        timeout_seconds: Annotated[int, Field(strict=True, ge=1, le=900)] = 60,
    ) -> dict[str, Any]:
        """Run a named fixed-argv project check with timeout and bounded captured output."""
        policy = config.project_policy(project)
        valid_name(profile, "command profile")
        try:
            argv = policy.command_profiles[profile]
        except KeyError as exc:
            raise PublicError("unknown command profile for this project") from exc
        if not argv:
            raise PublicError("empty command profile")
        root = config.project_root(project)
        timeout = min(timeout_seconds, config.max_command_seconds)
        result = _execute(argv, cwd=root, timeout=timeout, output_limit=config.max_output_bytes)
        return {
            "project": project,
            "profile": profile,
            **result,
            "passed": result["exit_code"] == 0,
            "shell_used": False,
        }

    @tool("dev_snapshot_create", risk="workspace_write", mission_safe=False)
    def dev_snapshot_create(
        project: Project,
        paths: Annotated[list[RelativePath], Field(min_length=1, max_length=2_000)],
    ) -> dict[str, Any]:
        """Create a content-hashed rollback snapshot in separate MCP state storage."""
        if len(paths) > config.max_snapshot_files:
            raise PublicError("too many snapshot paths")
        root = config.project_root(project)
        entries = []
        total = 0
        for relative in paths:
            file_path = config.resolve_path(project, relative)
            if not file_path.is_file():
                raise PublicError("snapshots accept regular files only")
            size = file_path.stat().st_size
            total += size
            if total > config.max_snapshot_total_bytes:
                raise PublicError("snapshot exceeds the total byte limit")
            data = file_path.read_bytes()
            entries.append(
                {
                    "path": relative,
                    "base64": base64.b64encode(data).decode("ascii"),
                    "sha256": sha256_bytes(data),
                    "mode": stat.S_IMODE(file_path.stat().st_mode),
                }
            )
        snapshot_id = uuid.uuid4().hex
        payload = {
            "schema_version": "1.0",
            "snapshot_id": snapshot_id,
            "project": project,
            "project_root_name": root.name,
            "entries": entries,
        }
        payload["content_sha256"] = sha256_bytes(canonical_json(payload).encode())
        destination = config.snapshot_path(project, snapshot_id)
        atomic_write(destination, (canonical_json(payload) + "\n").encode())
        return {
            "snapshot_id": snapshot_id,
            "project": project,
            "files": len(entries),
            "total_bytes": total,
            "content_sha256": payload["content_sha256"],
        }

    @tool("dev_snapshot_restore", risk="workspace_write", mission_safe=False)
    def dev_snapshot_restore(
        project: Project,
        snapshot_id: Annotated[str, Field(min_length=32, max_length=32)],
        expected_hashes: dict[RelativePath, Annotated[str, Field(max_length=64)]],
    ) -> dict[str, Any]:
        """Restore a snapshot only when every current file matches the caller's expected hash."""
        source = config.snapshot_path(project, snapshot_id)
        payload = json.loads(source.read_text(encoding="utf-8"))
        claimed_hash = payload.pop("content_sha256", None)
        if payload.get("project") != project or claimed_hash != sha256_bytes(
            canonical_json(payload).encode()
        ):
            raise PublicError("snapshot integrity or project binding failed")
        entries = payload.get("entries", [])
        if set(expected_hashes) != {entry["path"] for entry in entries}:
            raise PublicError("expected_hashes must cover exactly the snapshot paths")
        staged = []
        for entry in entries:
            relative = entry["path"]
            file_path = config.resolve_path(project, relative, for_write=True)
            if file_path.exists():
                current = _sha256_file(file_path, config.max_snapshot_total_bytes)
            else:
                current = ""
            if current != expected_hashes[relative]:
                raise PublicError(f"current hash mismatch for {relative}; no files restored")
            data = base64.b64decode(entry["base64"], validate=True)
            if sha256_bytes(data) != entry["sha256"]:
                raise PublicError("snapshot entry hash mismatch")
            staged.append((file_path, data, int(entry["mode"])))
        restored = []
        for file_path, data, mode in staged:
            atomic_write(file_path, data, mode=mode)
            restored.append(str(file_path.name))
        return {
            "project": project,
            "snapshot_id": snapshot_id,
            "restored": restored,
            "count": len(staged),
        }

    @tool("dev_secret_scan")
    def dev_secret_scan(
        project: Project,
        path: RelativePath = "",
        max_findings: SmallInt = 100,
    ) -> dict[str, Any]:
        """Scan project text for secret shapes without returning the matched secrets."""
        root = config.project_root(project)
        findings = []
        files_scanned = 0
        for file_path in config.iter_project_files(project, path):
            try:
                if file_path.stat().st_size > config.max_file_bytes:
                    continue
                text = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            files_scanned += 1
            for line_number, line in enumerate(text.splitlines(), 1):
                for kind, pattern in _SECRET_PATTERNS.items():
                    if pattern.search(line):
                        findings.append(
                            {
                                "path": str(file_path.relative_to(root)),
                                "line": line_number,
                                "kind": kind,
                                "secret_returned": False,
                            }
                        )
                        if len(findings) >= max_findings:
                            return {
                                "findings": findings,
                                "files_scanned": files_scanned,
                                "truncated": True,
                            }
        return {
            "findings": findings,
            "files_scanned": files_scanned,
            "truncated": False,
        }
