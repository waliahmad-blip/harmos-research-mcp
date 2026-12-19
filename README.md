<div align="center">

# 🔮 harmos-research-mcp

**95-tool cryptographic research & offensive-ops MCP server**

[![Version](https://img.shields.io/badge/version-0.4.1-8a2be2?style=for-the-badge)]()
[![Tools](https://img.shields.io/badge/tools-95-ff6b35?style=for-the-badge)]()
[![PQC](https://img.shields.io/badge/PQC-FIPS%20203%2F204%2F205%2F206-00c896?style=for-the-badge)]()
[![FRI](https://img.shields.io/badge/FRI-Max%20n%E2%82%80%3D4096-e63946?style=for-the-badge)]()
[![Self-tests](https://img.shields.io/badge/self--tests-10%2F10%20domains-2ec4b6?style=for-the-badge)]()
[![License](https://img.shields.io/badge/provenance-container%20reconstruction-6c757d?style=for-the-badge)]()

*Post-quantum crypto · Zero-knowledge building blocks · Exact mathematics · Scoped red-team ops · Deterministic mission engine*

</div>

---

## ⚡ What is this?

A **Model Context Protocol** server exposing 95 deterministic, bounded tools across 12 domains — built for cryptographic research, STARK/FRI experimentation, post-quantum key agreement, and authorized offensive operations. Everything is exact-integer, schema-validated, rate-limited, and bearer-authenticated. No floats in field math. No unbounded allocations. No silent parameter weakening.

```
┌─────────────────────────────────────────────────────────────┐
│  harmos-research-mcp 0.4.1                                  │
├──────────────┬──────────────┬──────────────┬───────────────┤
│  🔐 PQC      │  🧮 Math/ZK  │  🌀 FRI/STARK │  🎯 Cyber     │
│  ML-KEM      │  exact fields │  n₀ up to    │  scoped TCP   │
│  ML-DSA      │  R1CS check   │  4096        │  HTTP/TLS     │
│  SLH-DSA     │  Poseidon 1/2 │  SHA-512     │  IOC extract  │
│  Falcon      │  batch inv    │  Merkle      │  purple team  │
│  hybrid KEM  │  interpolation│  STARK provers│  allowlist   │
├──────────────┼──────────────┼──────────────┼───────────────┤
│  🧬 Life     │  💊 Medicine  │  💰 Finance   │  🛠️ Dev/Mission│
│  DNA/RNA     │  BMI/BSA      │  NPV/IRR     │  git tools    │
│  FASTA       │  molar units  │  VaR/amort   │  snapshots    │
│  translation │  Cockcroft    │  portfolio   │  mission DAG  │
│              │  Gault        │  econ        │  evidence     │
└──────────────┴──────────────┴──────────────┴───────────────┘
```

---

## 🌀 The FRI / STARK stack (the crown jewels)

| Property | Value |
|----------|-------|
| **Field** | `p = 3·2³⁰ + 1 = 3221225473` (2-adicity 30, generator 5) |
| **Merkle** | SHA-512, domain-separated (`HARMOS-FRI-LEAF/NODE/ALPHA/QUERY`) |
| **Max trace** | `n₀ = 4096` (lifted from 64 in 0.4.1) |
| **Max proof** | 2 MB JSON (measured: 694 KB @ n₀=4096, 33 queries) |
| **Queries** | 33–64, Fiat-Shamir derived, SHA-512 transcript |
| **Fold** | `f(x²) = (f(x)+f(−x))/2 + α·(f(x)−f(−x))/(2x)` |
| **Provenance** | backend SHA-256 pinned at import time |

### Two working STARK provers (companion repo tooling)

```
🌸 Fibonacci AIR          🔷 Square-chain AIR
   linear constraints        degree-2: f[i+1] = f[i]²
   constant quotient         quotient degree 255, ALL coeffs nonzero
   n=256, blowup 8           n=256, blowup 8
   ─────────────────────────────────────────────
   both: SHA-512 Fiat-Shamir → LDE → server fri_prove/fri_verify
   live-verified end-to-end, determinism + tamper audits green
```

**Honest security accounting:** the experimental field gives ~20.6 bits/query proximity, ~15.5 bits Johnson-regime at 33 queries (conjectural). This is a research adapter, not a 128-bit production STARK — labeled, never hidden.

---

## 🔐 Post-quantum (liboqs 0.17.0)

| Algorithm | FIPS | Status |
|-----------|------|--------|
| ML-KEM-512/768/1024 | 203 | ✅ live, ct = 768/1088/1568 B |
| ML-DSA-44/65/87 | 204 | ✅ live, sig = 2420/3309/4627 B |
| SLH-DSA (full family) | 205 | ✅ live, sig = 7856 B |
| FN-DSA / Falcon-512/1024 | 206 | ✅ live, sig = 654 B |
| Hybrid X25519 + ML-KEM-768 | — | ✅ HKDF-bound, both public keys + secrets feed the KDF |

---

## 🧮 Hash pinning (verified, not trusted)

| Instance | Params | KAT source |
|----------|--------|------------|
| `bn254_t3_x5_rf8_rp56_horizen` | Poseidon2, RF=8 RP=56 α=5, 80 RCs (grumpkin sponge, native binary) | Horizen zkhash KATs, commit `055bde3` |
| `bn254_t3_x5_rf8_rp57_iaik` | Poseidon, RF=8 RP=57 | Ingonyama/IAIK upstream, commit `5194ead` |
| `bls12_381_t5_x5_rf8_rp60_iaik` | Poseidon, RF=8 RP=60 | Ingonyama/IAIK upstream |

All three live-verified byte-for-byte against pinned vectors. `production_certified: false` everywhere — honestly.

---

## 🎯 Cyber ops (scoped, ticketed, fail-closed)

- **Scopes:** `local-lab` → `127.0.0.1`, `::1`, `172.20.0.0/24`, `172.17.0.0/16`, `192.168.18.0/24`
- **Auth:** per-scope ticket from process env (≥16 chars), constant-time compare, never returned by any tool
- **Enforcement:** target allowlist checked *before* DNS; DNS-escape rejected; port allowlist; passive tools (IOC extraction, purple coverage) work ticket-free
- **Fail-closed:** no ticket env = active scanning fully dead. Verified live.

---

## 🛠️ Mission engine

Declarative DAG runs with hash-linked evidence chains:

```json
{
  "name": "demo",
  "steps": [
    {"id": "s1", "tool": "math_mod_pow",
     "arguments": {"base": "2", "exponent": "10", "modulus": "1000"}},
    {"id": "s2", "tool": "math_gcd_extended",
     "arguments": {"a": {"$ref": "steps.s1.result.result"}, "b": "27"}}
  ]
}
```

**0.4.1 coercion v3:** manifest args are target-aware — `StrictInt` params get string→int, str-annotated params get int→str, unknown params get blind integer-string coercion. Hand-written manifests with `"5"` just work.

---

## 🚀 Run it

```bash
docker run -d --name harmos-research-mcp \
  --network harmos-mcp-net \
  --restart unless-stopped \
  --env-file /path/to/env.txt \
  -v harmos-state:/state \
  harmos/research-mcp:0.4.1
```

Required env: `MCP_BEARER_TOKEN` (≥32 chars), `MCP_HOST=0.0.0.0`, `MCP_PORT=8080`.
Optional: `HARMOS_CYBER_LOCALLAB_TICKET` (activates scoped cyber ops), `NUMBA_DISABLE_JIT`.

Health: `GET /healthz` · MCP endpoint: `POST /mcp` (streamable HTTP, bearer auth, DNS-rebinding guard requires proper Host header).

---

## 🧪 Test status (all executed, none imagined)

| Suite | Result |
|-------|--------|
| `platform_self_test` | ✅ 10/10 domains |
| `pqc_ops_v2` self-test | ✅ 11/11 |
| `cyber_ops` self-test | ✅ 8/8 |
| Evaluation pack | ✅ 25/25 (13 golden / 6 negative / 6 adversarial) |
| Hypothesis property suite | ✅ 12/12 (derandomized, fixed seed) |
| FRI tamper matrix | ✅ final-values, query, non-canonical, non-pow2, over-cap all caught |
| STARK pipelines ×2 | ✅ all stages, determinism + tamper audits |

---

## 📜 Provenance (honest)

This repository was **reconstructed from the live 0.4.1 container's `/app` extraction** after the original build context was lost. Root commit `663a792` states this explicitly. The original `a2b1ac7` (95-tool platform release) history is not recoverable. The Rust source for the `harmos-poseidon2` native binary is a known gap — the binary itself ships in the image, pinned by SHA-256 provenance at import.

### 0.4.1 changelog (vs 0.4.0)

- 💊 **Molar medical units** — mmol/L ↔ mg/dL for glucose (M=180.156), creatinine (M=113.12), bilirubin (M=584.66); per-analyte dimensions, cross-analyte rejected
- 🎯 **Mission arg coercion v3** — target-aware string/int coercion, 8/8 oracle + live verified
- 🌀 **FRI cap lift** — MAX_N0 64 → 4096, proof limit 400 KB → 2 MB (measured, not guessed)
- 🔒 **Cyber scope expansion** — docker networks + LAN in local-lab scope, ticket env activation
- ⚡ **galois/numba pin** — JIT re-enabled, kills the 45 s first-Poseidon-call latency

---

<div align="center">

*Built and battle-verified by the noorix-infra-hardening campaign · 2026-06-19*

**`production_certified: false` — because honesty is the only real certification.** 🔬

</div>