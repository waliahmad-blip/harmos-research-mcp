"""Knowledge, specialist profiles, cross-domain missions, evidence, and evaluations."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Annotated, Any, Callable, List, get_args, get_origin, get_type_hints

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field, StrictBool, StrictInt, StrictStr, field_validator

from .platform_common import (
    TOOL_REGISTRY,
    PublicError,
    StrictModel,
    atomic_write,
    call_registered,
    canonical_json,
    redact,
    register_tool,
    registry_metadata,
    sha256_json,
)
from .platform_config import PlatformConfig

_QUERY = re.compile(r"[A-Za-z0-9_+.-]{1,64}")
_STEP_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")

_INTEGER_STRING = re.compile(r"^[+-]?[0-9]{1,1024}$")


def _coerce_mission_arguments(
    arguments: dict[str, Any], function: Callable[..., Any] | None = None
) -> dict[str, Any]:
    """Coerce mission-manifest arguments for strict-mode tool validation.

    Manifest JSON frequently carries integers as strings (hand-written
    manifests, shell-generated payloads). Tool handlers validate with
    pydantic strict=True, which rejects "5" for a StrictInt parameter and
    rejects 5 for a DecimalText (str-annotated) parameter. Blind coercion
    in the wrong direction breaks the latter, so coercion is target-aware
    when the tool function is known:

    - parameter annotated StrictInt / int / list[int]: string -> int
    - parameter annotated str (DecimalText and friends): int -> str
    - unknown parameter type: string matching ^[+-]?[0-9]{1,1024}$ -> int

    Recursion applies through lists and dicts. The 1024-digit bound stops
    a hostile manifest from inflating memory.
    """
    hints: dict[str, Any] = {}
    if function is not None:
        try:
            hints = get_type_hints(function)
        except Exception:
            hints = {}

    def wants_int(annotation: Any) -> bool:
        origin = get_origin(annotation)
        if origin is list or origin is List:
            args = get_args(annotation)
            return bool(args) and wants_int(args[0])
        if annotation is StrictInt or annotation is int:
            return True
        return str(annotation).endswith("StrictInt]") or str(annotation).endswith("int]")

    def wants_str(annotation: Any) -> bool:
        return annotation is str or annotation is StrictStr

    def coerce(value: Any, annotation: Any, blind: bool) -> Any:
        # blind=True (unknown annotation): coerce integer-shaped strings to int.
        # blind=False (known annotation): coerce only in the direction the
        # annotation demands, never the reverse.
        if isinstance(value, str):
            if blind or wants_int(annotation):
                if _INTEGER_STRING.fullmatch(value):
                    return int(value)
            return value
        if isinstance(value, int) and not isinstance(value, bool):
            if not blind and wants_str(annotation):
                return str(value)
            return value
        if isinstance(value, list):
            element_annotation = Any
            origin = get_origin(annotation)
            if (origin is list or origin is List) and get_args(annotation):
                element_annotation = get_args(annotation)[0]
            return [coerce(item, element_annotation, blind) for item in value]
        if isinstance(value, dict):
            return {key: coerce(item, annotation, blind) for key, item in value.items()}
        return value

    result: dict[str, Any] = {}
    for key, value in arguments.items():
        annotation = hints.get(key, Any)
        blind = function is None or annotation is Any
        result[key] = coerce(value, annotation, blind)
    return result


class MissionStep(StrictModel):
    id: StrictStr
    tool: StrictStr
    arguments: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[StrictStr] = Field(default_factory=list, max_length=32)
    expect: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def valid_id(cls, value: str) -> str:
        if not _STEP_ID.fullmatch(value):
            raise ValueError("invalid step ID")
        return value


class MissionManifest(StrictModel):
    name: Annotated[str, Field(min_length=1, max_length=128)]
    steps: Annotated[list[MissionStep], Field(min_length=1, max_length=32)]
    stop_on_error: StrictBool = True


class EvaluationCase(StrictModel):
    id: StrictStr
    tool: StrictStr
    arguments: dict[str, Any] = Field(default_factory=dict)
    kind: str = "golden"
    expect: dict[str, Any] = Field(default_factory=dict)
    expect_error: StrictBool = False


def _config_file(config: PlatformConfig, configured: str) -> Path:
    relative = Path(configured)
    if relative.is_absolute() or ".." in relative.parts:
        raise PublicError("configured knowledge/evaluation path must be repository-relative")
    root = Path(__file__).resolve().parents[2]
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise PublicError("configured data path escapes the repository")
    return path


def _load_data(config: PlatformConfig, configured: str) -> dict[str, Any]:
    path = _config_file(config, configured)
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != "1.0":
        raise PublicError("unsupported domain-pack data schema")
    return data


def _expected_subset(actual: Any, expected: Any, path: str = "result") -> list[str]:
    """Compare a small declarative expected subset without executing expressions."""
    failures = []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [f"{path}: expected object"]
        for key, value in expected.items():
            if key not in actual:
                failures.append(f"{path}.{key}: missing")
            else:
                failures.extend(_expected_subset(actual[key], value, f"{path}.{key}"))
    elif isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) < len(expected):
            return [f"{path}: expected list prefix of length {len(expected)}"]
        for index, value in enumerate(expected):
            failures.extend(_expected_subset(actual[index], value, f"{path}[{index}]"))
    elif actual != expected:
        failures.append(f"{path}: expected {expected!r}, got {actual!r}")
    return failures


def _resolve_refs(value: Any, results: dict[str, dict[str, Any]]) -> Any:
    if isinstance(value, dict):
        if set(value) == {"$ref"}:
            reference = value["$ref"]
            if not isinstance(reference, str) or not reference.startswith("steps."):
                raise PublicError("references must use steps.<id>.result[.<path>]")
            parts = reference.split(".")
            if len(parts) < 3 or parts[1] not in results or parts[2] != "result":
                raise PublicError("reference points to an unavailable step result")
            current: Any = results[parts[1]]["result"]
            for part in parts[3:]:
                if isinstance(current, dict) and part in current:
                    current = current[part]
                elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
                    current = current[int(part)]
                else:
                    raise PublicError("reference path does not exist")
            return current
        return {key: _resolve_refs(item, results) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve_refs(item, results) for item in value]
    return value


def _validate_manifest(manifest: MissionManifest) -> dict[str, Any]:
    identifiers = [step.id for step in manifest.steps]
    if len(set(identifiers)) != len(identifiers):
        raise PublicError("mission step IDs must be unique")
    known = set(identifiers)
    domains = set()
    for step in manifest.steps:
        spec = TOOL_REGISTRY.get(step.tool)
        if spec is None:
            raise PublicError(f"unknown mission tool: {step.tool}")
        if not spec.mission_safe:
            raise PublicError(f"tool is not enabled for autonomous missions: {step.tool}")
        if any(dependency not in known or dependency == step.id for dependency in step.depends_on):
            raise PublicError(f"invalid dependencies for step {step.id}")
        domains.add(spec.domain)
    pending = set(identifiers)
    completed = set()
    while pending:
        ready = [
            step.id
            for step in manifest.steps
            if step.id in pending and set(step.depends_on) <= completed
        ]
        if not ready:
            raise PublicError("mission dependency graph contains a cycle")
        completed.update(ready)
        pending.difference_update(ready)
    return {
        "valid": True,
        "steps": len(manifest.steps),
        "domains": sorted(domains),
        "acyclic": True,
    }


def register_mission_tools(mcp: Any, metrics: Any, config: PlatformConfig) -> None:
    """Register local knowledge, missions, evidence verification, and promotion evaluations."""

    def tool(name: str, domain: str = "platform", mission_safe: bool = False) -> Any:
        return register_tool(
            mcp,
            metrics,
            name=name,
            domain=domain,
            risk="deterministic_compute",
            mission_safe=mission_safe,
        )

    @tool("knowledge_pack_list")
    def knowledge_pack_list() -> dict[str, Any]:
        """List installed curated knowledge packs and their maturity, not MCP tool counts."""
        data = _load_data(config, config.knowledge_path)
        return {
            "packs": [
                {key: value for key, value in pack.items() if key != "entries"}
                | {"entry_count": len(pack.get("entries", []))}
                for pack in data["packs"]
            ],
            "registration_is_not_expertise": True,
        }

    @tool("knowledge_search", mission_safe=True)
    def knowledge_search(
        query: Annotated[str, Field(min_length=1, max_length=256)],
        pack_name: Annotated[str, Field(max_length=64)] = "",
        limit: Annotated[int, Field(strict=True, ge=1, le=50)] = 10,
    ) -> dict[str, Any]:
        """Search curated local domain knowledge with deterministic token ranking."""
        tokens = sorted(set(_QUERY.findall(query.casefold())))[:16]
        if not tokens:
            raise PublicError("query contains no searchable tokens")
        data = _load_data(config, config.knowledge_path)
        ranked = []
        for pack in data["packs"]:
            if pack_name and pack["name"] != pack_name:
                continue
            for entry in pack.get("entries", []):
                title = entry["title"].casefold()
                text = entry["text"].casefold()
                tags = " ".join(entry.get("tags", [])).casefold()
                score = sum(
                    4 * (token in title) + 2 * (token in tags) + (token in text) for token in tokens
                )
                if score:
                    ranked.append(
                        (
                            -score,
                            pack["name"],
                            entry["id"],
                            {
                                "pack": pack["name"],
                                "maturity": pack["maturity"],
                                **entry,
                                "score": score,
                            },
                        )
                    )
        ranked.sort(key=lambda item: item[:3])
        return {
            "results": [item[3] for item in ranked[:limit]],
            "query_tokens": tokens,
            "local_curated_baseline": True,
            "source_review_required_for_high_impact_use": True,
        }

    @tool("agent_profile_list")
    def agent_profile_list() -> dict[str, Any]:
        """List specialist operating profiles, allowed domains, and sign-off requirements."""
        data = _load_data(config, config.knowledge_path)
        return {
            "profiles": data.get("agent_profiles", []),
            "profile_does_not_promote_tool_maturity": True,
        }

    @tool("platform_tool_registry")
    def platform_tool_registry() -> dict[str, Any]:
        """Return the expanded tool registry with domains, risk classes, and mission policy."""
        tools = registry_metadata()
        by_domain: dict[str, int] = {}
        for item in tools:
            by_domain[item["domain"]] = by_domain.get(item["domain"], 0) + 1
        return {
            "tools": tools,
            "expanded_tool_count": len(tools),
            "by_domain": by_domain,
        }

    @tool("mission_validate")
    def mission_validate(manifest: MissionManifest) -> dict[str, Any]:
        """Validate a cross-domain mission DAG, tool policy, references, and assertions."""
        result = _validate_manifest(manifest)
        identifiers = {step.id for step in manifest.steps}
        for step in manifest.steps:

            def inspect(value: Any, *, step: MissionStep = step) -> None:
                if isinstance(value, dict):
                    if set(value) == {"$ref"}:
                        reference = value["$ref"]
                        parts = reference.split(".") if isinstance(reference, str) else []
                        if len(parts) < 3 or parts[0] != "steps" or parts[1] not in identifiers:
                            raise PublicError(f"invalid reference in step {step.id}")
                    for item in value.values():
                        inspect(item)
                elif isinstance(value, list):
                    for item in value:
                        inspect(item)

            inspect(step.arguments)
        return {
            **result,
            "manifest_sha256": sha256_json(manifest.model_dump(mode="json")),
        }

    @tool("mission_run")
    def mission_run(manifest: MissionManifest) -> dict[str, Any]:
        """Execute a bounded mission and persist hash-linked evidence."""
        _validate_manifest(manifest)
        mission_id = uuid.uuid4().hex
        pending = {step.id: step for step in manifest.steps}
        results: dict[str, dict[str, Any]] = {}
        entries = []
        status = "passed"
        chain = "0" * 64
        while pending:
            ready = [
                step
                for step in manifest.steps
                if step.id in pending
                and all(dependency in results for dependency in step.depends_on)
            ]
            if not ready:
                status = "failed_dependency"
                break
            progressed = False
            for step in ready:
                if status == "failed" and manifest.stop_on_error:
                    break
                progressed = True
                entry: dict[str, Any] = {
                    "step_id": step.id,
                    "tool": step.tool,
                    "depends_on": step.depends_on,
                }
                try:
                    tool_spec = TOOL_REGISTRY.get(step.tool)
                    arguments = _coerce_mission_arguments(
                        _resolve_refs(step.arguments, results),
                        tool_spec.handler if tool_spec is not None else None,
                    )
                    entry["arguments_redacted"] = redact(arguments)
                    entry["request_sha256"] = sha256_json(arguments)
                    output = call_registered(step.tool, arguments)
                    output = redact(output)
                    failures = _expected_subset(output, step.expect)
                    entry.update(
                        {
                            "status": "passed" if not failures else "assertion_failed",
                            "assertion_failures": failures,
                            "result": output,
                            "response_sha256": sha256_json(output),
                        }
                    )
                    results[step.id] = {"result": output, "status": entry["status"]}
                    if failures:
                        status = "failed"
                except (ToolError, PublicError, ValueError, TypeError) as exc:
                    message = str(exc)[:1_000]
                    entry.update({"status": "error", "error": message})
                    results[step.id] = {"status": "error", "error": message}
                    status = "failed"
                chain = sha256_json({"previous": chain, "entry": entry})
                entry["chain_sha256"] = chain
                entries.append(entry)
                pending.pop(step.id)
                if status == "failed" and manifest.stop_on_error:
                    break
            if not progressed:
                break
        if pending and status == "passed":
            status = "failed_dependency"
        record = {
            "schema_version": "1.0",
            "mission_id": mission_id,
            "name": manifest.name,
            "manifest_sha256": sha256_json(manifest.model_dump(mode="json")),
            "manifest_redacted": redact(manifest.model_dump(mode="json")),
            "status": status,
            "entries": entries,
            "final_chain_sha256": chain,
        }
        record["evidence_sha256"] = sha256_json(record)
        destination = config.mission_path(mission_id)
        atomic_write(destination, (canonical_json(record) + "\n").encode())
        return {
            "mission_id": mission_id,
            "status": status,
            "steps_executed": len(entries),
            "steps_pending": sorted(pending),
            "results": results,
            "evidence_sha256": record["evidence_sha256"],
            "final_chain_sha256": chain,
            "integrity_verification_not_domain_certification": True,
        }

    @tool("mission_verify")
    def mission_verify(
        mission_id: Annotated[str, Field(min_length=32, max_length=32)],
    ) -> dict[str, Any]:
        """Independently recompute a stored mission evidence chain and all entry hashes."""
        path = config.mission_path(mission_id)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PublicError("mission evidence is unavailable or invalid") from exc
        claimed = record.pop("evidence_sha256", None)
        recomputed = sha256_json(record)
        chain = "0" * 64
        checks = []
        for entry in record.get("entries", []):
            claimed_chain = entry.pop("chain_sha256", None)
            chain = sha256_json({"previous": chain, "entry": entry})
            checks.append(
                {
                    "step_id": entry.get("step_id"),
                    "chain_valid": claimed_chain == chain,
                    "request_hash_present": bool(entry.get("request_sha256")),
                    "response_hash_valid": entry.get("response_sha256")
                    == sha256_json(entry.get("result"))
                    if entry.get("status") != "error"
                    else True,
                }
            )
        return {
            "mission_id": mission_id,
            "valid": claimed == recomputed
            and chain == record.get("final_chain_sha256")
            and all(item["chain_valid"] and item["response_hash_valid"] for item in checks),
            "evidence_sha256_valid": claimed == recomputed,
            "final_chain_valid": chain == record.get("final_chain_sha256"),
            "steps": checks,
            "domain_correctness_proven": False,
            "independent_reexecution_performed": False,
        }

    @tool("evaluation_pack_list")
    def evaluation_pack_list() -> dict[str, Any]:
        """List golden, negative, and adversarial evaluation packs and promotion gates."""
        data = _load_data(config, config.evaluation_path)
        return {"packs": [{**pack, "cases": len(pack.get("cases", []))} for pack in data["packs"]]}

    @tool("evaluation_run")
    def evaluation_run(pack_name: StrictStr) -> dict[str, Any]:
        """Run golden, negative, and adversarial cases through real validation."""
        data = _load_data(config, config.evaluation_path)
        pack = next((item for item in data["packs"] if item["name"] == pack_name), None)
        if pack is None:
            raise PublicError("unknown evaluation pack")
        results = []
        for raw_case in pack.get("cases", []):
            case = EvaluationCase.model_validate(raw_case)
            if case.tool not in TOOL_REGISTRY:
                results.append(
                    {
                        "id": case.id,
                        "kind": case.kind,
                        "passed": False,
                        "error": "tool is not registered",
                    }
                )
                continue
            try:
                output = call_registered(case.tool, case.arguments)
                failures = _expected_subset(output, case.expect)
                passed = not case.expect_error and not failures
                result = {
                    "id": case.id,
                    "kind": case.kind,
                    "passed": passed,
                    "assertion_failures": failures,
                    "error_expected": case.expect_error,
                }
            except (ToolError, PublicError, ValueError, TypeError):
                result = {
                    "id": case.id,
                    "kind": case.kind,
                    "passed": case.expect_error,
                    "error_expected": case.expect_error,
                }
            results.append(result)
        kinds = {kind: {"passed": 0, "total": 0} for kind in ("golden", "negative", "adversarial")}
        for result in results:
            bucket = kinds.setdefault(result["kind"], {"passed": 0, "total": 0})
            bucket["total"] += 1
            bucket["passed"] += int(result["passed"])
        return {
            "pack": pack_name,
            "passed": all(item["passed"] for item in results),
            "case_count": len(results),
            "passed_count": sum(item["passed"] for item in results),
            "by_kind": kinds,
            "results": results,
        }

    @tool("promotion_gate_evaluate")
    def promotion_gate_evaluate(pack_name: StrictStr) -> dict[str, Any]:
        """Evaluate evidence for expert review; never self-promote a pack to expert status."""
        data = _load_data(config, config.evaluation_path)
        pack = next((item for item in data["packs"] if item["name"] == pack_name), None)
        if pack is None:
            raise PublicError("unknown evaluation pack")
        evaluation = evaluation_run(pack_name)
        required = {"golden", "negative", "adversarial"}
        present = {case.get("kind") for case in pack.get("cases", [])}
        gates = {
            "all_cases_passed": evaluation["passed"],
            "required_case_classes_present": required <= present,
            "minimum_12_cases": len(pack.get("cases", [])) >= 12,
            "provenance_present": bool(pack.get("provenance")),
            "human_expert_review_recorded": bool(pack.get("human_expert_review")),
        }
        eligible = all(gates[key] for key in gates if key != "human_expert_review_recorded")
        return {
            "pack": pack_name,
            "gates": gates,
            "eligible_for_expert_evaluation": eligible,
            "maturity_remains": "experimental" if not eligible else "validated_candidate",
            "expert_evaluated": False,
            "bounded_autonomous_approved": False,
            "promotion_requires": "independent_domain_expert_review_and_operational_approval",
        }

    @tool("platform_self_test")
    def platform_self_test(include_poseidon2: StrictBool = True) -> dict[str, Any]:
        """Run core no-network checks across every deterministic domain."""
        checks: dict[str, bool] = {}
        checks["math"] = (
            call_registered(
                "math_polynomial_evaluate",
                {"coefficients": [1, 2, 3], "point": 4, "modulus": "3221225473"},
            )["result"]
            == "57"
        )
        checks["r1cs"] = call_registered(
            "zk_r1cs_verify",
            {
                "modulus": "3221225473",
                "witness": [1, 3, 4, 12],
                "constraints": [
                    {
                        "a": {"terms": [{"index": 1, "coefficient": 1}]},
                        "b": {"terms": [{"index": 2, "coefficient": 1}]},
                        "c": {"terms": [{"index": 3, "coefficient": 1}]},
                    }
                ],
            },
        )["satisfied"]
        checks["medicine"] = (
            call_registered("medicine_bmi", {"weight_kg": "80", "height_m": "2"})["bmi_kg_m2"]
            == "20"
        )
        checks["life_sciences"] = (
            call_registered(
                "life_dna_transform",
                {"sequence": "ACGTN", "operation": "reverse_complement"},
            )["sequence"]
            == "NACGT"
        )
        checks["finance"] = (
            call_registered(
                "finance_npv",
                {"rate_per_period": "0", "cashflows": ["-100", "60", "60"]},
            )["npv"]
            == "20"
        )
        checks["web3"] = call_registered(
            "web3_address_validate",
            {"address": "0x52908400098527886E0F7030069857D2E4169EE7"},
        )["checksum_valid"]
        checks["cybersecurity"] = (
            call_registered(
                "cyber_purple_coverage",
                {"techniques": ["T1", "T2"], "executed": ["T1"], "detected": ["T1"]},
            )["detection_coverage_of_executed"]
            == 1.0
        )
        checks["knowledge"] = bool(
            call_registered("knowledge_search", {"query": "Poseidon", "limit": 3})["results"]
        )
        checks["poseidon"] = call_registered("zk_poseidon_self_test", {})["passed"]
        if include_poseidon2:
            checks["poseidon2"] = call_registered("zk_poseidon2_self_test", {})["passed"]
        return {
            "passed": all(checks.values()),
            "checks": checks,
            "network_tests": False,
            "workspace_writes": False,
            "production_certification": False,
        }
