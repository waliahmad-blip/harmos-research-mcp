"""Bounded FRI/ZK tools backed by the pinned experimental Harmos implementation."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Annotated, Any, Self, get_args, get_type_hints

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .backends import harmos_fri_backend as _fri
from .observability import Metrics

MIN_QUERIES = 33
MAX_QUERIES = 64
# Lifted from 64 for real STARK traces: n0=2^12 (4096) covers typical
# trace widths. Measured 2026-06-19: prove 0.30s, verify 0.03s, proof
# JSON 694KB at n0=4096 with 33 queries. MAX_PROOF_JSON_BYTES raised
# to 2MB to admit that size with headroom; the MCP transport >1MB RST
# finding means clients must POST proofs in a single request under the
# server's own body limit (verified working at 694KB).
MAX_N0 = 4096
MAX_ROUNDS = MAX_N0.bit_length() - 2
MAX_PATH_LENGTH = MAX_N0.bit_length() - 1
MAX_PROOF_JSON_BYTES = 2_000_000
FP = int(_fri.FP)

FieldElement = Annotated[int, Field(strict=True, ge=0, lt=FP)]
Evaluations = Annotated[list[FieldElement], Field(min_length=2, max_length=MAX_N0)]
QueryCount = Annotated[int, Field(strict=True, ge=MIN_QUERIES, le=MAX_QUERIES)]
HexDigest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]


def _verify_provenance() -> dict[str, Any]:
    path = Path(__file__).with_name("backends") / "harmos_fri_provenance.json"
    provenance = json.loads(path.read_text(encoding="utf-8"))
    backend_path = Path(_fri.__file__).resolve()
    actual = hashlib.sha256(backend_path.read_bytes()).hexdigest()
    if actual != provenance["backend_sha256"]:
        raise RuntimeError("Pinned Harmos FRI backend hash mismatch")
    if provenance.get("copied_without_modification") is not True:
        raise RuntimeError("Harmos FRI backend provenance is invalid")
    return provenance


PROVENANCE = _verify_provenance()


class QueryRoundInput(BaseModel):
    """Typed FRI query-round input; all integers are strict JSON integers."""

    model_config = ConfigDict(extra="forbid", strict=True)

    idx: int = Field(ge=0)
    idx2: int = Field(ge=0)
    v1: FieldElement
    v2: FieldElement
    path1: list[HexDigest] = Field(max_length=MAX_PATH_LENGTH)
    path2: list[HexDigest] = Field(max_length=MAX_PATH_LENGTH)


class FriProofInput(BaseModel):
    """Bounded Harmos FRI proof with structural validation before backend access."""

    model_config = ConfigDict(extra="forbid", strict=True)

    n0: int = Field(ge=2, le=MAX_N0)
    roots: list[HexDigest] = Field(max_length=MAX_ROUNDS)
    final_values: list[FieldElement] = Field(min_length=2, max_length=2)
    queries: list[list[QueryRoundInput]] = Field(
        min_length=MIN_QUERIES,
        max_length=MAX_QUERIES,
    )

    @model_validator(mode="after")
    def validate_shape(self) -> Self:
        if self.n0 & (self.n0 - 1):
            raise ValueError("n0 must be a power of two")
        rounds = self.n0.bit_length() - 2
        if len(self.roots) != rounds:
            raise ValueError(f"expected {rounds} Merkle roots for n0={self.n0}")
        for index, query in enumerate(self.queries):
            if len(query) != rounds:
                raise ValueError(f"query {index} must contain exactly {rounds} rounds")
        return self


def _validate_evaluations(evaluations: list[int]) -> None:
    if not isinstance(evaluations, list) or not 2 <= len(evaluations) <= MAX_N0:
        raise ToolError(f"evaluations must contain 2..{MAX_N0} field elements")
    if len(evaluations) & (len(evaluations) - 1):
        raise ToolError("evaluation count must be a power of two")
    for value in evaluations:
        if type(value) is not int or not 0 <= value < FP:
            raise ToolError(f"field elements must be canonical integers in [0, {FP})")


def _validate_query_count(num_queries: int) -> None:
    if type(num_queries) is not int or not MIN_QUERIES <= num_queries <= MAX_QUERIES:
        raise ToolError(f"num_queries must be an integer in [{MIN_QUERIES}, {MAX_QUERIES}]")


def _encode(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _encode(getattr(value, field.name)) for field in dataclasses.fields(value)
        }
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    if type(value) is int:
        return value
    raise ToolError(f"unsupported backend proof value: {type(value).__name__}")


def _proof_json(proof: dict[str, Any]) -> bytes:
    return json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode_proof(proof: FriProofInput):
    data = proof.model_dump(mode="python")
    hints = get_type_hints(_fri.FriProof)
    query_round_type = get_args(get_args(hints["queries"])[0])[0]
    return _fri.FriProof(
        n0=data["n0"],
        roots=[bytes.fromhex(root) for root in data["roots"]],
        final_values=data["final_values"],
        queries=[
            [
                query_round_type(
                    idx=round_data["idx"],
                    idx2=round_data["idx2"],
                    v1=round_data["v1"],
                    v2=round_data["v2"],
                    path1=[bytes.fromhex(node) for node in round_data["path1"]],
                    path2=[bytes.fromhex(node) for node in round_data["path2"]],
                )
                for round_data in query
            ]
            for query in data["queries"]
        ],
    )


def capabilities() -> dict[str, Any]:
    return {
        "backend": "harmos_experimental",
        "backend_source_commit": PROVENANCE["source_commit"],
        "backend_sha256": PROVENANCE["backend_sha256"],
        "copied_without_modification": True,
        "field": "harmos_fp_3x2^30_plus_1",
        "field_modulus": FP,
        "koalabear": False,
        "min_queries": MIN_QUERIES,
        "max_queries": MAX_QUERIES,
        "max_n0": MAX_N0,
        "max_proof_json_bytes": MAX_PROOF_JSON_BYTES,
        "production_certified": False,
        "security_claim": (
            "experimental research adapter; no bit-security or production certification claim"
        ),
    }


def prove_evaluations(evaluations: list[int], num_queries: int = MIN_QUERIES) -> dict[str, Any]:
    _validate_evaluations(evaluations)
    _validate_query_count(num_queries)
    try:
        proof = _fri.prove(evaluations, num_queries)
    except Exception as exc:
        raise ToolError("Harmos FRI backend rejected the evaluation request") from exc
    try:
        self_verified = bool(_fri.verify(proof, min_queries=num_queries))
    except Exception as exc:
        raise ToolError("Harmos FRI backend failed to verify its generated proof") from exc
    if not self_verified:
        raise ToolError("Harmos FRI backend generated a proof that did not verify")
    encoded = _encode(proof)
    validated = FriProofInput.model_validate(encoded)
    proof_dict = validated.model_dump(mode="json")
    serialized = _proof_json(proof_dict)
    if len(serialized) > MAX_PROOF_JSON_BYTES:
        raise ToolError("encoded proof exceeds the MCP proof-size safety limit")
    return {
        "backend": "harmos_experimental",
        "field_modulus": FP,
        "n0": len(evaluations),
        "query_count": num_queries,
        "proof": proof_dict,
        "proof_sha256": hashlib.sha256(serialized).hexdigest(),
        "proof_json_bytes": len(serialized),
        "self_verified": True,
        "production_certified": False,
    }


def verify_proof(proof: FriProofInput, min_queries: int = MIN_QUERIES) -> dict[str, Any]:
    _validate_query_count(min_queries)
    serialized = _proof_json(proof.model_dump(mode="json"))
    if len(serialized) > MAX_PROOF_JSON_BYTES:
        raise ToolError("proof exceeds the MCP proof-size safety limit")
    if len(proof.queries) < min_queries:
        accepted = False
    else:
        backend_proof = _decode_proof(proof)
        try:
            accepted = bool(_fri.verify(backend_proof, min_queries=min_queries))
        except Exception:
            accepted = False
    return {
        "backend": "harmos_experimental",
        "field_modulus": FP,
        "n0": proof.n0,
        "query_count": len(proof.queries),
        "min_queries": min_queries,
        "valid": accepted,
        "production_certified": False,
    }


def self_test() -> dict[str, Any]:
    evaluations = [(index * index + 3 * index + 7) % FP for index in range(16)]
    first = prove_evaluations(evaluations)
    second = prove_evaluations(evaluations)
    tampered_dict = copy.deepcopy(first["proof"])
    tampered_dict["final_values"][0] = (tampered_dict["final_values"][0] + 1) % FP
    tampered = FriProofInput.model_validate(tampered_dict)
    checks = {
        "deterministic_proof": first["proof_sha256"] == second["proof_sha256"],
        "honest_proof_verifies": verify_proof(FriProofInput.model_validate(first["proof"]))[
            "valid"
        ],
        "final_value_tamper_rejected": not verify_proof(tampered)["valid"],
    }
    if not all(checks.values()):
        raise ToolError(f"FRI self-test failed: {checks}")
    return {
        "backend": "harmos_experimental",
        "checks": checks,
        "query_count": MIN_QUERIES,
        "production_certified": False,
    }


def register_fri_zk_tools(mcp: Any, metrics: Metrics) -> None:
    def call(name: str, operation, *args):
        try:
            result = operation(*args)
        except ToolError:
            metrics.tool_calls.labels(name, "error").inc()
            raise
        except Exception as exc:
            metrics.tool_calls.labels(name, "error").inc()
            raise ToolError(f"{name} failed safely") from exc
        metrics.tool_calls.labels(name, "success").inc()
        return result

    @mcp.tool()
    def fri_capabilities() -> dict[str, Any]:
        """Return the pinned experimental FRI backend, field, and safety limits."""
        return call("fri_capabilities", capabilities)

    @mcp.tool()
    def fri_prove(
        evaluations: Evaluations,
        num_queries: QueryCount = MIN_QUERIES,
    ) -> dict[str, Any]:
        """Prove a bounded Harmos-field evaluation vector; experimental research only."""
        return call("fri_prove", prove_evaluations, evaluations, num_queries)

    @mcp.tool()
    def fri_verify(
        proof: FriProofInput,
        min_queries: QueryCount = MIN_QUERIES,
    ) -> dict[str, Any]:
        """Verify a bounded Harmos FRI proof with a minimum 33-query policy floor."""
        return call("fri_verify", verify_proof, proof, min_queries)

    @mcp.tool()
    def fri_self_test() -> dict[str, Any]:
        """Run deterministic proof, verification, and tamper-rejection checks."""
        return call("fri_self_test", self_test)
