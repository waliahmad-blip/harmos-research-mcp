"""Advanced exact mathematics and bounded ZK building-block adapters."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import math
import re
import subprocess
import threading
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, StrictInt, StrictStr

from .platform_common import PublicError, StrictModel, register_tool
from .platform_config import PlatformConfig

DecimalText = Annotated[str, Field(min_length=1, max_length=1_024)]
SmallDegree = Annotated[int, Field(strict=True, ge=0, le=4096)]
_INTEGER = re.compile(r"^-?[0-9]+$")
_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617
_POSEIDON2_INSTANCE = "bn254_t3_x5_rf8_rp56_horizen"
_POSEIDON2_VECTOR = [
    0x0BB61D24DACA55EEBCB1929A82650F328134334DA98EA4F847F760054F4A3033,
    0x303B6F7C86D043BFCBCC80214F26A30277A15D3F74CA654992DEFE7FF8D03570,
    0x1ED25194542B12EEF8617361C3BA7C52E660B145994427CC86296242CF766EC8,
]


def _integer(value: str, *, positive: bool = False, maximum_digits: int = 1_024) -> int:
    if not _INTEGER.fullmatch(value) or len(value.lstrip("-")) > maximum_digits:
        raise PublicError("expected a bounded base-10 integer string")
    result = int(value)
    if positive and result <= 0:
        raise PublicError("integer must be positive")
    return result


def _prime(modulus: str) -> int:
    value = _integer(modulus, positive=True, maximum_digits=256)
    if value <= 2:
        raise PublicError("field modulus must exceed two")
    import sympy

    if not sympy.isprime(value):
        raise PublicError("field modulus must be prime")
    return value


def _canonical(value: int, modulus: int) -> int:
    if not 0 <= value < modulus:
        raise PublicError("field element is not canonical")
    return value


def _matrix_shape(matrix: list[list[int]], *, square: bool = False) -> tuple[int, int]:
    if not matrix or len(matrix) > 64 or not matrix[0] or len(matrix[0]) > 64:
        raise PublicError("matrix dimensions must be between 1 and 64")
    columns = len(matrix[0])
    if any(len(row) != columns for row in matrix) or (square and len(matrix) != columns):
        raise PublicError("matrix has inconsistent or invalid dimensions")
    return len(matrix), columns


class Term(StrictModel):
    index: int = Field(ge=0, le=4095)
    coefficient: StrictInt


class LinearCombination(StrictModel):
    terms: list[Term] = Field(max_length=256)


class R1CSConstraint(StrictModel):
    a: LinearCombination
    b: LinearCombination
    c: LinearCombination


_POSEIDON_LOCK = threading.RLock()


@lru_cache(maxsize=2)
def _poseidon_instance(name: str) -> tuple[Any, int, int, str]:
    """Construct only pinned upstream reference instances, never generated parameters."""
    import poseidon

    with contextlib.redirect_stdout(io.StringIO()):
        if name == "bn254_t3_x5_rf8_rp57_iaik":
            instance = poseidon.Poseidon(
                poseidon.parameters.prime_254,
                128,
                5,
                2,
                t=3,
                full_round=8,
                partial_round=57,
                rc_list=poseidon.parameters.round_constants_254,
                mds_matrix=poseidon.parameters.matrix_254,
            )
            expected = "0x0fca49b798923ab0239de1c9e7a4a9a2210312b6a2f616d18b5a87f9b628ae29"
            return instance, 3, int(poseidon.parameters.prime_254), expected
        if name == "bls12_381_t5_x5_rf8_rp60_iaik":
            instance = poseidon.Poseidon(
                poseidon.parameters.prime_255,
                128,
                5,
                4,
                t=5,
                full_round=8,
                partial_round=60,
                rc_list=poseidon.parameters.round_constants_255,
                mds_matrix=poseidon.parameters.matrix_255,
            )
            expected = "0x65ebf8671739eeb11fb217f2d5c5bf4a0c3f210e3f3cd3b08b5db75675d797f7"
            return instance, 5, int(poseidon.parameters.prime_255), expected
    raise PublicError("unknown pinned Poseidon instance")


@lru_cache(maxsize=256)
def _poseidon_output(name: str, inputs: tuple[int, ...]) -> int:
    instance, _, _, _ = _poseidon_instance(name)
    with contextlib.redirect_stdout(io.StringIO()):
        return int(instance.run_hash(list(inputs)))


def _poseidon_hash(name: str, inputs: list[int]) -> dict[str, Any]:
    # The upstream run_hash method mutates instance state; serialize construction and use.
    with _POSEIDON_LOCK:
        _, width, modulus, _ = _poseidon_instance(name)
        if len(inputs) != width:
            raise PublicError(
                f"this pinned Poseidon permutation-hash requires exactly {width} inputs"
            )
        canonical = [_canonical(value, modulus) for value in inputs]
        output = _poseidon_output(name, tuple(canonical))
    return {
        "instance": name,
        "backend": "ingonyama_poseidon_hash",
        "backend_version": "0.1.4",
        "upstream_commit": "5194eadce26b3fe4b1c4fe2a5ca9f6436f3b0e3d",
        "field_modulus": str(modulus),
        "inputs": [str(value) for value in canonical],
        "output": str(output),
        "output_hex": hex(output),
        "semantics": "upstream_run_hash_exact_width_zero_padding_not_used",
        "production_certified": False,
    }


def _poseidon2_call(config: PlatformConfig, mode: str, inputs: list[int]) -> dict[str, Any]:
    if any(not 0 <= value < _BN254 for value in inputs):
        raise PublicError("Poseidon2 input is outside the BN254 scalar field")
    binary = Path(config.poseidon2_binary)
    if not binary.is_file():
        raise PublicError("pinned Poseidon2 native backend is unavailable")
    payload = json.dumps({"mode": mode, "inputs": [str(value) for value in inputs]})
    try:
        result = subprocess.run(  # noqa: S603
            [str(binary)],
            input=payload,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PublicError("Poseidon2 backend failed or timed out") from exc
    if result.returncode != 0 or len(result.stdout) > 16_384:
        raise PublicError("Poseidon2 backend rejected the bounded request")
    try:
        response = json.loads(result.stdout)
        outputs = [int(value) for value in response["outputs"]]
    except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise PublicError("Poseidon2 backend returned an invalid response") from exc
    if any(not 0 <= value < _BN254 for value in outputs):
        raise PublicError("Poseidon2 backend returned a noncanonical field element")
    return {
        "instance": _POSEIDON2_INSTANCE,
        "backend": "horizen_zkhash_poseidon2",
        "upstream_commit": "055bde3f4782731ba5f5ce5888a440a94327eaf3",
        "field_modulus": str(_BN254),
        "outputs": [str(value) for value in outputs],
        "production_certified": False,
    }


def register_math_zk_tools(mcp: Any, metrics: Any, config: PlatformConfig) -> None:
    """Register exact math, constraint checking, and pinned hash-reference adapters."""

    def tool(name: str, domain: str = "advanced_math") -> Any:
        return register_tool(
            mcp,
            metrics,
            name=name,
            domain=domain,
            risk="deterministic_compute",
        )

    @tool("math_capabilities")
    def math_capabilities() -> dict[str, Any]:
        """Describe deterministic arithmetic, algebra, number theory, and matrix operations."""
        return {
            "exact_integer_strings": True,
            "sympy_available": importlib.util.find_spec("sympy") is not None,
            "operations": [
                "extended_gcd",
                "modular_power",
                "linear_congruence",
                "chinese_remainder",
                "primality",
                "bounded_factorization",
                "polynomial_evaluation",
                "finite_field_interpolation",
                "matrix_multiplication",
                "bareiss_determinant",
                "batch_field_inversion",
            ],
            "maximum_decimal_digits": 1_024,
            "maximum_matrix_dimension": 64,
        }

    @tool("math_gcd_extended")
    def math_gcd_extended(a: DecimalText, b: DecimalText) -> dict[str, Any]:
        """Compute gcd and Bézout coefficients with exact integers."""
        left, right = _integer(a), _integer(b)
        old_r, r = abs(left), abs(right)
        old_s, s = 1, 0
        old_t, t = 0, 1
        while r:
            quotient = old_r // r
            old_r, r = r, old_r - quotient * r
            old_s, s = s, old_s - quotient * s
            old_t, t = t, old_t - quotient * t
        if left < 0:
            old_s = -old_s
        if right < 0:
            old_t = -old_t
        return {
            "gcd": str(old_r),
            "x": str(old_s),
            "y": str(old_t),
            "verified": left * old_s + right * old_t == old_r,
        }

    @tool("math_mod_pow")
    def math_mod_pow(
        base: DecimalText, exponent: DecimalText, modulus: DecimalText
    ) -> dict[str, Any]:
        """Compute a bounded modular exponentiation exactly."""
        base_value = _integer(base)
        exponent_value = _integer(exponent, maximum_digits=18)
        modulus_value = _integer(modulus, positive=True)
        if exponent_value < 0 or modulus_value <= 1:
            raise PublicError("exponent must be nonnegative and modulus must exceed one")
        result = pow(base_value, exponent_value, modulus_value)
        return {"result": str(result), "modulus": str(modulus_value)}

    @tool("math_linear_congruence")
    def math_linear_congruence(
        a: DecimalText, b: DecimalText, modulus: DecimalText
    ) -> dict[str, Any]:
        """Solve a*x = b (mod m), returning all incongruent solutions."""
        left, right = _integer(a), _integer(b)
        mod = _integer(modulus, positive=True)
        if mod <= 1:
            raise PublicError("modulus must exceed one")
        divisor = math.gcd(left, mod)
        if right % divisor:
            return {"solvable": False, "solutions": [], "solution_count": 0}
        reduced_mod = mod // divisor
        first = (right // divisor * pow(left // divisor, -1, reduced_mod)) % reduced_mod
        if divisor > 1_000_000:
            raise PublicError("solution enumeration exceeds the one-million bound")
        solutions = [first + index * reduced_mod for index in range(divisor)]
        return {
            "solvable": True,
            "solutions": [str(value) for value in solutions],
            "solution_count": divisor,
            "verified": all((left * value - right) % mod == 0 for value in solutions),
        }

    @tool("math_crt")
    def math_crt(
        residues: Annotated[list[StrictStr], Field(min_length=1, max_length=32)],
        moduli: Annotated[list[StrictStr], Field(min_length=1, max_length=32)],
    ) -> dict[str, Any]:
        """Solve a pairwise-coprime Chinese remainder system."""
        if len(residues) != len(moduli):
            raise PublicError("residue and modulus counts differ")
        remainder = [_integer(value) for value in residues]
        mods = [_integer(value, positive=True) for value in moduli]
        if any(value <= 1 for value in mods):
            raise PublicError("every modulus must exceed one")
        for index, left in enumerate(mods):
            for right in mods[index + 1 :]:
                if math.gcd(left, right) != 1:
                    raise PublicError("CRT moduli must be pairwise coprime")
        product = math.prod(mods)
        solution = 0
        for residue, mod in zip(remainder, mods, strict=False):
            partial = product // mod
            solution += residue * partial * pow(partial, -1, mod)
        solution %= product
        return {
            "solution": str(solution),
            "modulus": str(product),
            "verified": all(
                solution % mod == residue % mod
                for residue, mod in zip(remainder, mods, strict=False)
            ),
        }

    @tool("math_is_prime")
    def math_is_prime(value: DecimalText) -> dict[str, Any]:
        """Test primality with SymPy; input is bounded to 256 decimal digits."""
        candidate = _integer(value, maximum_digits=256)
        if candidate < 0:
            return {"prime": False, "backend": "sympy"}
        import sympy

        return {"prime": bool(sympy.isprime(candidate)), "backend": "sympy"}

    @tool("math_factor_integer")
    def math_factor_integer(
        value: Annotated[str, Field(max_length=40)],
    ) -> dict[str, Any]:
        """Factor a bounded integer and explicitly report incomplete factorization."""
        candidate = _integer(value, maximum_digits=40)
        if abs(candidate) < 2:
            raise PublicError("factorization requires an integer with absolute value at least two")
        import sympy

        factors = sympy.factorint(abs(candidate), limit=1_000_000)
        complete = all(sympy.isprime(factor) for factor in factors)
        return {
            "sign": -1 if candidate < 0 else 1,
            "factors": {str(factor): exponent for factor, exponent in sorted(factors.items())},
            "complete": bool(complete),
            "verified_product": math.prod(factor**exponent for factor, exponent in factors.items())
            == abs(candidate),
            "backend": "sympy_factorint_limit_1000000",
        }

    @tool("math_polynomial_evaluate")
    def math_polynomial_evaluate(
        coefficients: Annotated[list[StrictInt], Field(min_length=1, max_length=4096)],
        point: StrictInt,
        modulus: DecimalText,
    ) -> dict[str, Any]:
        """Evaluate an ascending-coefficient polynomial over a prime field using Horner's rule."""
        mod = _prime(modulus)
        _canonical(point, mod)
        result = 0
        for coefficient in reversed(coefficients):
            result = (result * point + coefficient) % mod
        return {
            "result": str(result),
            "degree": len(coefficients) - 1,
            "modulus": str(mod),
        }

    @tool("math_polynomial_interpolate")
    def math_polynomial_interpolate(
        x_values: Annotated[list[StrictInt], Field(min_length=1, max_length=128)],
        y_values: Annotated[list[StrictInt], Field(min_length=1, max_length=128)],
        modulus: DecimalText,
    ) -> dict[str, Any]:
        """Interpolate a unique polynomial over a prime field with Lagrange coefficients."""
        if len(x_values) != len(y_values):
            raise PublicError("x/y lengths differ")
        mod = _prime(modulus)
        xs = [_canonical(value, mod) for value in x_values]
        ys = [_canonical(value, mod) for value in y_values]
        if len(set(xs)) != len(xs):
            raise PublicError("interpolation points must be distinct")
        coefficients = [0] * len(xs)
        for index, (x_i, y_i) in enumerate(zip(xs, ys, strict=False)):
            basis = [1]
            denominator = 1
            for other, x_j in enumerate(xs):
                if index == other:
                    continue
                updated = [0] * (len(basis) + 1)
                for power, coefficient in enumerate(basis):
                    updated[power] = (updated[power] - coefficient * x_j) % mod
                    updated[power + 1] = (updated[power + 1] + coefficient) % mod
                basis = updated
                denominator = denominator * (x_i - x_j) % mod
            scale = y_i * pow(denominator, -1, mod) % mod
            for power, coefficient in enumerate(basis):
                coefficients[power] = (coefficients[power] + scale * coefficient) % mod
        verified = True
        for x_value, y_value in zip(xs, ys, strict=False):
            evaluation = 0
            for coefficient in reversed(coefficients):
                evaluation = (evaluation * x_value + coefficient) % mod
            verified = verified and evaluation == y_value
        return {
            "coefficients": [str(value) for value in coefficients],
            "degree": len(coefficients) - 1,
            "verified": verified,
            "modulus": str(mod),
        }

    @tool("math_matrix_multiply")
    def math_matrix_multiply(
        left: Annotated[list[list[StrictInt]], Field(min_length=1, max_length=64)],
        right: Annotated[list[list[StrictInt]], Field(min_length=1, max_length=64)],
        modulus: DecimalText = "0",
    ) -> dict[str, Any]:
        """Multiply bounded integer matrices, optionally reducing modulo a positive integer."""
        left_rows, left_columns = _matrix_shape(left)
        right_rows, right_columns = _matrix_shape(right)
        if left_columns != right_rows:
            raise PublicError("matrix inner dimensions differ")
        mod = _integer(modulus)
        if mod < 0:
            raise PublicError("modulus cannot be negative")
        output = []
        for row in left:
            result_row = []
            for column in range(right_columns):
                value = sum(row[k] * right[k][column] for k in range(left_columns))
                result_row.append(value % mod if mod else value)
            output.append(result_row)
        return {"result": output, "rows": left_rows, "columns": right_columns}

    @tool("math_matrix_determinant")
    def math_matrix_determinant(
        matrix: Annotated[list[list[StrictInt]], Field(min_length=1, max_length=64)],
    ) -> dict[str, Any]:
        """Compute an exact integer determinant using fraction-free Bareiss elimination."""
        size, _ = _matrix_shape(matrix, square=True)
        work = [row.copy() for row in matrix]
        sign = 1
        previous = 1
        for pivot in range(size - 1):
            if work[pivot][pivot] == 0:
                swap = next((row for row in range(pivot + 1, size) if work[row][pivot]), None)
                if swap is None:
                    return {"determinant": "0", "rank_deficient": True}
                work[pivot], work[swap] = work[swap], work[pivot]
                sign *= -1
            for row in range(pivot + 1, size):
                for column in range(pivot + 1, size):
                    numerator = (
                        work[row][column] * work[pivot][pivot]
                        - work[row][pivot] * work[pivot][column]
                    )
                    work[row][column] = numerator // previous
            previous = work[pivot][pivot]
            for row in range(pivot + 1, size):
                work[row][pivot] = 0
        determinant = sign * work[-1][-1]
        return {"determinant": str(determinant), "rank_deficient": determinant == 0}

    @tool("zk_field_batch_inverse", domain="zero_knowledge")
    def zk_field_batch_inverse(
        values: Annotated[list[StrictInt], Field(min_length=1, max_length=4096)],
        modulus: DecimalText,
    ) -> dict[str, Any]:
        """Invert nonzero field elements with one modular inverse and Montgomery batching."""
        mod = _prime(modulus)
        canonical = [_canonical(value, mod) for value in values]
        if 0 in canonical:
            raise PublicError("zero has no field inverse")
        prefixes = []
        accumulator = 1
        for value in canonical:
            prefixes.append(accumulator)
            accumulator = accumulator * value % mod
        inverse = pow(accumulator, -1, mod)
        output = [0] * len(canonical)
        for index in range(len(canonical) - 1, -1, -1):
            output[index] = inverse * prefixes[index] % mod
            inverse = inverse * canonical[index] % mod
        return {
            "inverses": [str(value) for value in output],
            "verified": all(
                value * inverse % mod == 1
                for value, inverse in zip(canonical, output, strict=False)
            ),
            "modulus": str(mod),
        }

    @tool("zk_r1cs_verify", domain="zero_knowledge")
    def zk_r1cs_verify(
        modulus: DecimalText,
        witness: Annotated[list[StrictInt], Field(min_length=1, max_length=4096)],
        constraints: Annotated[list[R1CSConstraint], Field(min_length=1, max_length=4096)],
    ) -> dict[str, Any]:
        """Check R1CS A·w * B·w = C·w; this is not a proof or zero-knowledge claim."""
        mod = _prime(modulus)
        values = [_canonical(value, mod) for value in witness]

        def evaluate(combination: LinearCombination) -> int:
            seen = set()
            total = 0
            for term in combination.terms:
                if term.index in seen or term.index >= len(values):
                    raise PublicError("R1CS terms must use unique in-range witness indices")
                seen.add(term.index)
                coefficient = _canonical(term.coefficient, mod)
                total = (total + coefficient * values[term.index]) % mod
            return total

        failures = []
        failure_count = 0
        for index, constraint in enumerate(constraints):
            left, right, expected = (
                evaluate(constraint.a),
                evaluate(constraint.b),
                evaluate(constraint.c),
            )
            if left * right % mod != expected:
                failure_count += 1
                if len(failures) < 128:
                    failures.append(index)
        return {
            "satisfied": failure_count == 0,
            "constraint_count": len(constraints),
            "failed_constraints": failures,
            "failure_count": failure_count,
            "failures_truncated": failure_count > len(failures),
            "modulus": str(mod),
            "proof_system": False,
            "zero_knowledge": False,
            "semantics": "constraint_satisfaction_only",
        }

    @tool("zk_capabilities", domain="zero_knowledge")
    def zk_capabilities() -> dict[str, Any]:
        """Report exact ZK adapter boundaries and pinned cryptographic backends."""
        return {
            "r1cs": "constraint_checker_not_a_proof_system",
            "poseidon_instances": [
                "bn254_t3_x5_rf8_rp57_iaik",
                "bls12_381_t5_x5_rf8_rp60_iaik",
            ],
            "poseidon_backend": "ingonyama_poseidon_hash==0.1.4",
            "poseidon2_instances": [_POSEIDON2_INSTANCE],
            "poseidon2_binary_available": Path(config.poseidon2_binary).is_file(),
            "poseidon2_semantics": [
                "exact_t3_permutation",
                "two_to_one_zero_slot_compression",
            ],
            "harmos_fri_field": "3*2^30+1",
            "koalabear_field": "2^31-2^24+1",
            "fields_conflated": False,
            "koalabear_poseidon_backend": False,
            "production_certified": False,
        }

    @tool("zk_poseidon_hash", domain="zero_knowledge")
    def zk_poseidon_hash(
        instance: Literal["bn254_t3_x5_rf8_rp57_iaik", "bls12_381_t5_x5_rf8_rp60_iaik"],
        inputs: Annotated[list[StrictInt], Field(min_length=3, max_length=5)],
    ) -> dict[str, Any]:
        """Hash an exact-width state with the pinned Ingonyama/IAIK Poseidon reference."""
        return _poseidon_hash(instance, inputs)

    @tool("zk_poseidon_self_test", domain="zero_knowledge")
    def zk_poseidon_self_test() -> dict[str, Any]:
        """Verify both original-Poseidon instances against upstream independent KATs."""
        checks = {}
        vectors = {}
        for name in ("bn254_t3_x5_rf8_rp57_iaik", "bls12_381_t5_x5_rf8_rp60_iaik"):
            _, width, _, expected = _poseidon_instance(name)
            result = _poseidon_hash(name, list(range(width)))
            checks[name] = int(result["output_hex"], 16) == int(expected, 16)
            vectors[name] = result["output_hex"]
        return {
            "passed": all(checks.values()),
            "checks": checks,
            "vectors": vectors,
            "vector_source": "ingonyama_upstream_tests_iaik_hadeshash",
            "production_certified": False,
        }

    @tool("zk_poseidon2_permute", domain="zero_knowledge")
    def zk_poseidon2_permute(
        state: Annotated[list[StrictInt], Field(min_length=3, max_length=3)],
    ) -> dict[str, Any]:
        """Apply the pinned Horizen BN254 t=3 Poseidon2 permutation."""
        result = _poseidon2_call(config, "permute", state)
        result["semantics"] = "exact_width_permutation"
        return result

    @tool("zk_poseidon2_compress", domain="zero_knowledge")
    def zk_poseidon2_compress(left: StrictInt, right: StrictInt) -> dict[str, Any]:
        """Compute upstream two-to-one compression permute(left,right,0)[0]."""
        result = _poseidon2_call(config, "compress", [left, right])
        result["semantics"] = "merkle_tree_hash_permute_left_right_zero_output_zero"
        return result

    @tool("zk_poseidon2_self_test", domain="zero_knowledge")
    def zk_poseidon2_self_test() -> dict[str, Any]:
        """Verify Poseidon2 against the pinned Horizen BN254 [0,1,2] known-answer test."""
        result = _poseidon2_call(config, "permute", [0, 1, 2])
        actual = [int(value) for value in result["outputs"]]
        return {
            "passed": actual == _POSEIDON2_VECTOR,
            "expected": [hex(value) for value in _POSEIDON2_VECTOR],
            "actual": [hex(value) for value in actual],
            "upstream_commit": result["upstream_commit"],
            "vector_source": "horizen_poseidon2_bn256_kats",
            "production_certified": False,
        }
