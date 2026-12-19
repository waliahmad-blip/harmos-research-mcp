"""Non-secret PQC adapter smoke test."""

import json

from harmos_mcp.pqc import capabilities, kem_self_test, signature_self_test


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def main() -> None:
    info = capabilities()
    require(info["library_version"] == "0.16.0", "wrong liboqs version")
    require(info["wrapper_version"] == "0.16.0.2", "wrong liboqs-python version")

    kem = kem_self_test()
    require(kem["passed"] is True, "KEM self-test failed")
    require(kem["public_key_bytes"] == 1_184, "unexpected ML-KEM public-key length")
    require(kem["ciphertext_bytes"] == 1_088, "unexpected ML-KEM ciphertext length")
    require(kem["shared_secret_bytes"] == 32, "unexpected shared-secret length")

    signature = signature_self_test("HARMOS PQC smoke")
    require(signature["passed"] is True, "signature self-test failed")
    require(signature["public_key_bytes"] == 1_952, "unexpected ML-DSA public-key length")

    print(
        json.dumps(
            {
                "capabilities": info,
                "kem": kem,
                "signature": signature,
                "pqc_smoke": "PASS",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
