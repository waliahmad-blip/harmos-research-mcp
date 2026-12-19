"""KUN — FRI commitment layer (rec 7).

Field p = 3*2^30 + 1 (2-adicity 30), generator 5. Folding:

    f_{i+1}(x^2) = (f_i(x) + f_i(-x))/2 + alpha_i (f_i(x) - f_i(-x))/(2x)

alpha_i is Fiat-Shamir-derived from round i's Merkle root; query indices
are FS-derived from all roots + the final layer, so proofs are fully
deterministic. Merkle leaves and nodes use domain-separated SHA-512
(D150: 64-byte digests). Python and Rust use matching field, transcript,
Merkle, folding and query derivations.
Protocol notes: harmos-backend/docs/FRI.md.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

FP = 3_221_225_473  # 3 * 2^30 + 1
GEN = 5
LEAF_PREFIX = b"HARMOS-FRI-LEAF\x00"
NODE_PREFIX = b"HARMOS-FRI-NODE\x00"
ALPHA_PREFIX = b"HARMOS-FRI-ALPHA"
QUERY_PREFIX = b"HARMOS-FRI-QUERY"


# ---------- field ----------
def fp_add(a: int, b: int) -> int:
    s = a + b
    return s - FP if s >= FP else s


def fp_sub(a: int, b: int) -> int:
    return a - b if a >= b else a + FP - b


def fp_mul(a: int, b: int) -> int:
    return (a * b) % FP


def fp_pow(base: int, exp: int) -> int:
    return pow(base, exp, FP)


def fp_inv(a: int) -> int:
    return pow(a, FP - 2, FP)


def fp_from_bytes(b: bytes) -> int:
    v = 0
    for byte in b:
        v = (v * 256 + byte) % FP
    return v


def domain(size: int) -> list[int]:
    if size < 2 or size & (size - 1) != 0:
        raise ValueError(f"domain size must be a power of two >= 2; got {size}")
    omega = fp_pow(GEN, (FP - 1) // size)
    out = [1] * size
    for i in range(1, size):
        out[i] = fp_mul(out[i - 1], omega)
    return out


# ---------- merkle ----------
def _sha(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def leaf_hash(v: int) -> bytes:
    return _sha(LEAF_PREFIX + v.to_bytes(4, "big"))


def _node_hash(l: bytes, r: bytes) -> bytes:
    return _sha(NODE_PREFIX + l + r)


def merkle_root(leaves: list[bytes]) -> bytes:
    level = list(leaves)
    while len(level) > 1:
        level = [_node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_path(leaves: list[bytes], index: int) -> list[bytes]:
    path: list[bytes] = []
    level = list(leaves)
    i = index
    while len(level) > 1:
        path.append(level[i ^ 1])
        level = [_node_hash(level[j], level[j + 1]) for j in range(0, len(level), 2)]
        i //= 2
    return path


def merkle_verify(
    root: bytes, leaf: bytes, index: int, path: list[bytes], count: int
) -> bool:
    if count < 2 or count & (count - 1) != 0 or index >= count:
        return False
    if len(path) != count.bit_length() - 1:
        return False
    h = leaf
    i = index
    for sib in path:
        h = _node_hash(h, sib) if i % 2 == 0 else _node_hash(sib, h)
        i //= 2
    return h == root


# ---------- proof types ----------
@dataclass(frozen=True)
class QueryRound:
    idx: int
    idx2: int
    v1: int
    v2: int
    path1: list[bytes] = field(default_factory=list)
    path2: list[bytes] = field(default_factory=list)


@dataclass(frozen=True)
class FriProof:
    n0: int
    roots: list[bytes]
    final_values: list[int]
    queries: list[list[QueryRound]]


# ---------- fiat-shamir ----------
def _be4(v: int) -> bytes:
    return v.to_bytes(4, "big")


def fs_alpha(round: int, root: bytes) -> int:
    return fp_from_bytes(_sha(ALPHA_PREFIX + _be4(round) + root))


def _query_seed(roots: list[bytes], finals: list[int], n0: int, q: int) -> bytes:
    return _sha(
        QUERY_PREFIX
        + b"".join(roots)
        + _be4(finals[0])
        + _be4(finals[1])
        + _be4(n0)
        + _be4(q)
    )


def _query_index(seed: bytes, t: int, n0: int) -> int:
    return fp_from_bytes(_sha(seed + _be4(t))) % n0


# ---------- fold ----------
def _fold(v1: int, v2: int, x: int, alpha: int) -> int:
    inv2 = fp_inv(2)
    s = fp_add(v1, v2)
    d = fp_sub(v1, v2)
    inv2x = fp_inv(fp_mul(2, x))
    return fp_add(fp_mul(s, inv2), fp_mul(alpha, fp_mul(d, inv2x)))


# ---------- prover ----------
def prove(evals: list[int], num_queries: int) -> FriProof:
    n0 = len(evals)
    if n0 < 2 or n0 & (n0 - 1) != 0:
        raise ValueError(f"eval count must be a power of two >= 2; got {n0}")
    if num_queries < 1:
        raise ValueError(f"num_queries must be >= 1; got {num_queries}")
    for v in evals:
        if not 0 <= v < FP:
            raise ValueError(f"evaluation {v} outside field")

    roots: list[bytes] = []
    leaves_per_round: list[list[bytes]] = []
    layers: list[list[int]] = []
    cur = list(evals)

    while len(cur) > 2:
        leaves = [leaf_hash(v) for v in cur]
        root = merkle_root(leaves)
        round_i = len(roots)
        alpha = fs_alpha(round_i, root)
        half = len(cur) // 2
        dom = domain(len(cur))
        nxt = [
            _fold(cur[j], cur[j + half], dom[j], alpha) for j in range(half)
        ]
        roots.append(root)
        leaves_per_round.append(leaves)
        layers.append(list(cur))
        cur = nxt

    final_values = [cur[0], cur[1]]

    seed = _query_seed(roots, final_values, n0, num_queries)
    queries: list[list[QueryRound]] = []
    for t in range(num_queries):
        j = _query_index(seed, t, n0)
        chain: list[QueryRound] = []
        for i, leaves in enumerate(leaves_per_round):
            ni = n0 >> i
            half = ni // 2
            idx2 = (j + half) % ni
            chain.append(
                QueryRound(
                    idx=j,
                    idx2=idx2,
                    v1=layers[i][j],
                    v2=layers[i][idx2],
                    path1=merkle_path(leaves, j),
                    path2=merkle_path(leaves, idx2),
                )
            )
            j %= half
        queries.append(chain)

    return FriProof(n0=n0, roots=roots, final_values=final_values, queries=queries)


# ---------- verifier ----------
def verify(proof: FriProof, min_queries: int | None = None) -> bool:
    n0 = proof.n0
    if n0 < 2 or n0 & (n0 - 1) != 0:
        return False
    if len(proof.final_values) != 2:
        return False
    rounds = n0.bit_length() - 2
    if len(proof.roots) != rounds:
        return False
    if not proof.queries:
        return False
    # Queue item 4: query count is a soundness parameter (each query buys
    # log2(blowup) proximity bits). Without a floor, a prover shrinks the
    # proof and silently collapses the margin. Optional enforcement keeps
    # legacy callers green; security-critical callers pass the config floor.
    if min_queries is not None and len(proof.queries) < min_queries:
        return False
    q = len(proof.queries)
    for v in proof.final_values:
        if not 0 <= v < FP:
            return False

    if rounds == 0:
        # n0 = 2: no folding rounds, no queries — the final values ARE the
        # commitment. Field-range is the only check.
        return all(0 <= v < FP for v in proof.final_values)

    seed = _query_seed(proof.roots, proof.final_values, n0, q)
    for t, chain in enumerate(proof.queries):
        if len(chain) != rounds:
            return False
        if chain[0].idx != _query_index(seed, t, n0):
            return False

    for chain in proof.queries:
        for i, qr in enumerate(chain):
            ni = n0 >> i
            half = ni // 2
            if qr.idx >= ni or qr.idx2 != (qr.idx + half) % ni:
                return False
            if not (0 <= qr.v1 < FP and 0 <= qr.v2 < FP):
                return False
            if not merkle_verify(proof.roots[i], leaf_hash(qr.v1), qr.idx, qr.path1, ni):
                return False
            if not merkle_verify(proof.roots[i], leaf_hash(qr.v2), qr.idx2, qr.path2, ni):
                return False
            x = domain(ni)[qr.idx % half]
            alpha = fs_alpha(i, proof.roots[i])
            # Orientation: the prover folds (low, high) per pair. A query
            # index >= half sits on the HIGH element of pair idx-half, so
            # v1/v2 arrive swapped and must be restored before folding —
            # otherwise the difference term flips sign.
            first, second = (qr.v1, qr.v2) if qr.idx < half else (qr.v2, qr.v1)
            predicted = _fold(first, second, x, alpha)
            if i + 1 < len(chain):
                nxt_qr = chain[i + 1]
                if nxt_qr.idx != qr.idx % half:
                    return False
                if nxt_qr.v1 != predicted:
                    return False
            else:
                if proof.final_values[qr.idx % half] != predicted:
                    return False
    return True


# ---------- helper: polynomial evaluations over the domain ----------
def poly_evals(coeffs: list[int], n: int) -> list[int]:
    dom = domain(n)
    out = []
    for x in dom:
        acc = 0
        for c in reversed(coeffs):
            acc = fp_add(fp_mul(acc, x), c)
        out.append(acc)
    return out
