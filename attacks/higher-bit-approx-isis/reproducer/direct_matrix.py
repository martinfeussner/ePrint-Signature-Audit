#!/usr/bin/env python3
"""Full-dimension public-block forgery for ePrint 2022/1144 Construction 1."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Row:
    name: str
    n: int
    m: int
    b: int
    k: int
    ell: int
    d: int
    s: float
    reported_y: float
    reported_e: float

    @property
    def q(self) -> int:
        return self.b**self.k

    @property
    def B(self) -> int:
        return self.b**self.d

    @property
    def Q(self) -> int:
        return self.q // self.B


ROWS = {
    "TW-1": Row("TW-1", 512, 3584, 2, 16, 11, 11, 1453.0, 1072.2, 428806.9),
    "TW-2": Row("TW-2", 1024, 7168, 2, 16, 11, 11, 2163.9, 1535.5, 607601.6),
}


def shake_values(label: bytes, count: int, modulus: int) -> list[int]:
    """Deterministic uniform values for power-of-two moduli."""
    if modulus <= 0 or modulus & (modulus - 1):
        raise ValueError("modulus must be a power of two")
    width = max(1, (modulus.bit_length() + 7) // 8)
    raw = hashlib.shake_256(label).digest(width * count)
    mask = modulus - 1
    return [
        int.from_bytes(raw[i * width : (i + 1) * width], "little") & mask
        for i in range(count)
    ]


def digest_values(values: Iterable[int], width: int = 2) -> str:
    state = hashlib.sha256()
    for value in values:
        state.update(int(value).to_bytes(width, "little"))
    return state.hexdigest()


def public_block(row: Row, seed: int) -> list[list[int]]:
    """Sample Ahat mod q, then apply the paper's HighBits_d/B map."""
    raw = shake_values(
        f"HBAISIS-PUBLIC|{row.name}|AHAT|{seed}".encode(), row.n * row.n, row.q
    )
    compressed = [value // row.B for value in raw]
    return [
        compressed[start : start + row.n]
        for start in range(0, len(compressed), row.n)
    ]


def matrix_digest(matrix: list[list[int]]) -> str:
    return digest_values((value for line in matrix for value in line), 1)


def gf2_inverse(matrix: list[list[int]]) -> list[int] | None:
    n = len(matrix)
    rows = []
    for i, line in enumerate(matrix):
        left = sum((value & 1) << j for j, value in enumerate(line))
        rows.append(left | (1 << (n + i)))
    for column in range(n):
        pivot = next(
            (candidate for candidate in range(column, n) if rows[candidate] >> column & 1),
            None,
        )
        if pivot is None:
            return None
        rows[column], rows[pivot] = rows[pivot], rows[column]
        pivot_row = rows[column]
        for other in range(n):
            if other != column and rows[other] >> column & 1:
                rows[other] ^= pivot_row
    mask = (1 << n) - 1
    if any(rows[i] & mask != 1 << i for i in range(n)):
        raise AssertionError("binary elimination failed")
    return [value >> n for value in rows]


def gf2_multiply(inverse: list[int], rhs: list[int]) -> list[int]:
    packed = sum((value & 1) << i for i, value in enumerate(rhs))
    return [(line & packed).bit_count() & 1 for line in inverse]


def matvec(matrix: list[list[int]], vector: list[int], modulus: int) -> list[int]:
    return [
        sum(value * coefficient for value, coefficient in zip(line, vector))
        % modulus
        for line in matrix
    ]


def hensel_solve(
    matrix: list[list[int]], inverse: list[int], rhs: list[int], modulus: int
) -> list[int]:
    solution = gf2_multiply(inverse, rhs)
    for bit in range(1, modulus.bit_length() - 1):
        scale = 1 << bit
        correction_rhs = []
        for line, target in zip(matrix, rhs):
            difference = target - sum(a * x for a, x in zip(line, solution))
            if difference % scale:
                raise AssertionError("Hensel invariant failed")
            correction_rhs.append((difference // scale) & 1)
        correction = gf2_multiply(inverse, correction_rhs)
        solution = [x + scale * delta for x, delta in zip(solution, correction)]
    if matvec(matrix, solution, modulus) != [value % modulus for value in rhs]:
        raise AssertionError("lifted solution missed target")
    return solution


def centered(value: int, modulus: int) -> int:
    value %= modulus
    return value if value < modulus // 2 else value - modulus


def norm(values: Iterable[int]) -> float:
    return math.sqrt(sum(value * value for value in values))


def find_control_seeds(row: Row) -> tuple[int, int]:
    positive = negative = None
    for seed in range(64):
        invertible = gf2_inverse(public_block(row, seed)) is not None
        if invertible and positive is None:
            positive = seed
        if not invertible and negative is None:
            negative = seed
        if positive is not None and negative is not None:
            return positive, negative
    raise AssertionError("could not obtain deterministic positive and singular controls")


def forge(row: Row, seed: int, message: str) -> dict[str, object]:
    matrix = public_block(row, seed)
    inverse = gf2_inverse(matrix)
    if inverse is None:
        return {
            "row": row.name,
            "seed": seed,
            "status": "EXPECTED_SINGULAR_PUBLIC_BLOCK",
            "compressed_ahat_sha256": matrix_digest(matrix),
        }
    hashed = shake_values(f"HBAISIS-HASH|{row.name}|{message}".encode(), row.n, row.q)
    rounded = [((value + row.B - 1) // row.B) % row.Q for value in hashed]
    solution = hensel_solve(matrix, inverse, rounded, row.Q)
    image = matvec(matrix, solution, row.Q)
    residual = [(row.B * value - target) % row.q for value, target in zip(image, hashed)]
    residual_centered = [centered(value, row.q) for value in residual]
    solution_centered = [centered(value, row.Q) for value in solution]
    signature_norm = norm(solution)
    signature_norm_centered = norm(solution_centered)
    residual_norm = norm(residual)
    residual_norm_centered = norm(residual_centered)
    alpha_floor = math.sqrt(row.n) * row.B * row.s
    tampered = solution[:]
    tampered[0] = (tampered[0] + 1) % row.Q
    checks = {
        "exact_public_product": image == rounded,
        "unsigned_signature_below_s": signature_norm <= row.s,
        "centered_signature_below_s": signature_norm_centered <= row.s,
        "unsigned_signature_below_displayed_norm": signature_norm <= row.reported_y,
        "unsigned_residual_below_displayed_norm": residual_norm <= row.reported_e,
        "unsigned_residual_below_section_6_4_floor": residual_norm <= alpha_floor,
        "centered_residual_below_section_6_4_floor": residual_norm_centered <= alpha_floor,
        "canonical_residual_coefficient_bound": max(residual) <= row.B - 1,
        "tamper_breaks_exact_rounded_target": matvec(matrix, tampered, row.Q) != rounded,
    }
    if not all(checks.values()):
        raise AssertionError(f"{row.name} verification check failed: {checks}")
    return {
        "row": row.name,
        "seed": seed,
        "status": "FRESH_MESSAGE_FORGERY_ACCEPTED",
        "n": row.n,
        "m": row.m,
        "q": row.q,
        "B": row.B,
        "Q": row.Q,
        "message": message,
        "signature_support": [row.n, 2 * row.n],
        "compressed_ahat_sha256": matrix_digest(matrix),
        "hash_sha256": digest_values(hashed),
        "solution_sha256": digest_values(solution),
        "signature_norm_unsigned": signature_norm,
        "signature_norm_centered": signature_norm_centered,
        "residual_norm_unsigned": residual_norm,
        "residual_norm_centered": residual_norm_centered,
        "max_unsigned_residual": max(residual),
        "paper_beta_floor_s": row.s,
        "paper_alpha_floor_sqrt_n_B_s": alpha_floor,
        "checks": checks,
    }


def key_success_probability(terms: int = 2048) -> float:
    return math.prod(1.0 - 2.0 ** (-i) for i in range(1, terms + 1))
