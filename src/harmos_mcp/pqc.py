"""Allowlisted PQC self-tests using pinned liboqs; no private material leaves the process."""

from __future__ import annotations

import hmac

import oqs
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .observability import Metrics

KEM_ALGORITHM = "ML-KEM-768"
SIG_ALGORITHM = "ML-DSA-65"
MAX_MESSAGE_BYTES = 4_096


def capabilities() -> dict[str, object]:
    """Return non-sensitive implementation and policy metadata."""
    return {
        "library": "liboqs",
        "library_version": oqs.oqs_version(),
        "wrapper": "liboqs-python",
        "wrapper_version": oqs.oqs_python_version(),
        "kem_algorithms": [KEM_ALGORITHM],
        "signature_algorithms": [SIG_ALGORITHM],
        "ephemeral_keys_only": True,
        "private_material_returned": False,
        "research_self_test_only": True,
    }


def _require_algorithm(actual: str, expected: str) -> None:
    if actual != expected:
        raise ToolError(f"algorithm must be exactly {expected}")


def kem_self_test(algorithm: str = KEM_ALGORITHM) -> dict[str, object]:
    """Exercise ML-KEM roundtrip, tamper rejection and truncated-input rejection."""
    _require_algorithm(algorithm, KEM_ALGORITHM)

    with (
        oqs.KeyEncapsulation(algorithm) as recipient,
        oqs.KeyEncapsulation(algorithm) as sender,
    ):
        public_key = recipient.generate_keypair()
        ciphertext, sender_secret = sender.encap_secret(public_key)
        recipient_secret = recipient.decap_secret(ciphertext)
        secrets_match = hmac.compare_digest(sender_secret, recipient_secret)

        altered = bytearray(ciphertext)
        altered[0] ^= 1
        altered_secret = recipient.decap_secret(bytes(altered))
        tamper_rejected = not hmac.compare_digest(sender_secret, altered_secret)

        try:
            recipient.decap_secret(ciphertext[:-1])
        except ValueError:
            short_ciphertext_rejected = True
        else:
            short_ciphertext_rejected = False

        return {
            "algorithm": algorithm,
            "shared_secret_match": secrets_match,
            "tamper_rejected": tamper_rejected,
            "short_ciphertext_rejected": short_ciphertext_rejected,
            "public_key_bytes": len(public_key),
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_bytes": len(sender_secret),
            "secrets_returned": False,
            "passed": secrets_match and tamper_rejected and short_ciphertext_rejected,
        }


def signature_self_test(
    message: str,
    algorithm: str = SIG_ALGORITHM,
) -> dict[str, object]:
    """Exercise ML-DSA verification, tamper rejection and truncated-key rejection."""
    _require_algorithm(algorithm, SIG_ALGORITHM)
    message_bytes = message.encode("utf-8")

    if not message_bytes:
        raise ToolError("message must not be empty")
    if len(message_bytes) > MAX_MESSAGE_BYTES:
        raise ToolError("message exceeds the 4096-byte safety limit")

    with oqs.Signature(algorithm) as signer, oqs.Signature(algorithm) as verifier:
        public_key = signer.generate_keypair()
        signature = signer.sign(message_bytes)
        verified = verifier.verify(message_bytes, signature, public_key)
        tamper_rejected = not verifier.verify(message_bytes + b"\x00", signature, public_key)

        try:
            verifier.verify(message_bytes, signature, public_key[:-1])
        except ValueError:
            short_public_key_rejected = True
        else:
            short_public_key_rejected = False

        return {
            "algorithm": algorithm,
            "verified": verified,
            "tamper_rejected": tamper_rejected,
            "short_public_key_rejected": short_public_key_rejected,
            "message_bytes": len(message_bytes),
            "public_key_bytes": len(public_key),
            "signature_bytes": len(signature),
            "private_material_returned": False,
            "passed": verified and tamper_rejected and short_public_key_rejected,
        }


def register_pqc_tools(mcp: MCPServer, metrics: Metrics) -> None:
    """Register the narrow PQC surface with outcome-only metrics."""

    @mcp.tool()
    def pqc_capabilities() -> dict[str, object]:
        """Report pinned PQC versions, allowlists and key-handling policy."""
        try:
            result = capabilities()
        except Exception:
            metrics.tool_calls.labels("pqc_capabilities", "error").inc()
            raise
        metrics.tool_calls.labels("pqc_capabilities", "success").inc()
        return result

    @mcp.tool()
    def pqc_kem_self_test(algorithm: str = KEM_ALGORITHM) -> dict[str, object]:
        """Run an ephemeral ML-KEM-768 self-test without returning secrets."""
        try:
            result = kem_self_test(algorithm)
        except Exception:
            metrics.tool_calls.labels("pqc_kem_self_test", "error").inc()
            raise
        metrics.tool_calls.labels("pqc_kem_self_test", "success").inc()
        return result

    @mcp.tool()
    def pqc_signature_self_test(
        message: str,
        algorithm: str = SIG_ALGORITHM,
    ) -> dict[str, object]:
        """Run an ephemeral ML-DSA-65 sign/verify and negative-path self-test."""
        try:
            result = signature_self_test(message, algorithm)
        except Exception:
            metrics.tool_calls.labels("pqc_signature_self_test", "error").inc()
            raise
        metrics.tool_calls.labels("pqc_signature_self_test", "success").inc()
        return result
