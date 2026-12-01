#!/usr/bin/env python3
"""Independent matrix-forgery replay; imports no primary attack module."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Row:
    name: str
    n: int
    m: int
    s: float
    displayed_y: float
    displayed_e: float
    q: int = 65536
    B: int = 2048
    Q: int = 32


ROWS = (
    Row("TW-1", 512, 3584, 1453.0, 1072.2, 428806.9),
    Row("TW-2", 1024, 7168, 2163.9, 1535.5, 607601.6),
)


def uniform(label: bytes, count: int, modulus: int) -> list[int]:
    width = max(1, (modulus.bit_length() + 7) // 8)
    stream = hashlib.shake_256(label).digest(width * count)
    mask = modulus - 1
    return [
        int.from_bytes(stream[i * width : (i + 1) * width], "little") & mask
        for i in range(count)
    ]


def make_block(row: Row, seed: int) -> list[list[int]]:
    original = uniform(
        f"HBAISIS-INDEPENDENT|{row.name}|AHAT|{seed}".encode(),
        row.n * row.n,
        row.q,
    )
    return [
        [value // row.B for value in original[start : start + row.n]]
        for start in range(0, len(original), row.n)
    ]


def matrix_digest(matrix: list[list[int]]) -> str:
    state = hashlib.sha256()
    for line in matrix:
        state.update(bytes(line))
    return state.hexdigest()


def solve_binary(matrix: list[list[int]], rhs: list[int]) -> list[int] | None:
    n = len(matrix)
    packed = []
    for i, line in enumerate(matrix):
        left = sum((value & 1) << j for j, value in enumerate(line))
        packed.append(left | ((rhs[i] & 1) << n))
    for column in range(n):
        pivot = next(
            (candidate for candidate in range(column, n) if packed[candidate] >> column & 1),
            None,
        )
        if pivot is None:
            return None
        packed[column], packed[pivot] = packed[pivot], packed[column]
        pivot_row = packed[column]
        for other in range(n):
            if other != column and packed[other] >> column & 1:
                packed[other] ^= pivot_row
    left_mask = (1 << n) - 1
    if any(packed[i] & left_mask != 1 << i for i in range(n)):
        raise AssertionError("independent binary elimination failed")
    return [(packed[i] >> n) & 1 for i in range(n)]


def matvec(matrix: list[list[int]], vector: list[int], modulus: int) -> list[int]:
    return [
        sum(a * x for a, x in zip(line, vector)) % modulus for line in matrix
    ]


def lift(matrix: list[list[int]], rhs: list[int], modulus: int) -> list[int] | None:
    solution = solve_binary(matrix, rhs)
    if solution is None:
        return None
    for bit in range(1, modulus.bit_length() - 1):
        divisor = 1 << bit
        correction_rhs = []
        for line, target in zip(matrix, rhs):
            difference = target - sum(a * x for a, x in zip(line, solution))
            if difference % divisor:
                raise AssertionError("independent lift invariant failed")
            correction_rhs.append((difference // divisor) & 1)
        correction = solve_binary(matrix, correction_rhs)
        if correction is None:
            raise AssertionError("invertible matrix became singular")
        solution = [x + divisor * bit_value for x, bit_value in zip(solution, correction)]
    if matvec(matrix, solution, modulus) != [value % modulus for value in rhs]:
        raise AssertionError("independent lifted solve failed")
    return solution


def centered(value: int, modulus: int) -> int:
    value %= modulus
    return value if value < modulus // 2 else value - modulus


def l2(values: list[int]) -> float:
    return math.sqrt(sum(value * value for value in values))


def find_seeds(row: Row) -> tuple[int, int]:
    positive = negative = None
    for seed in range(64):
        block = make_block(row, seed)
        invertible = solve_binary(block, [0] * row.n) is not None
        if invertible and positive is None:
            positive = seed
        if not invertible and negative is None:
            negative = seed
        if positive is not None and negative is not None:
            return positive, negative
    raise AssertionError("independent controls unavailable")


def run_row(row: Row) -> tuple[dict[str, object], dict[str, object]]:
    positive_seed, singular_seed = find_seeds(row)
    matrix = make_block(row, positive_seed)
    message = f"independent-fresh-message|{row.name}|{positive_seed}"
    hashed = uniform(message.encode(), row.n, row.q)
    rounded = [((value + row.B - 1) // row.B) % row.Q for value in hashed]
    solution = lift(matrix, rounded, row.Q)
    if solution is None:
        raise AssertionError("independent positive block is singular")
    image = matvec(matrix, solution, row.Q)
    residual = [(row.B * a - h) % row.q for a, h in zip(image, hashed)]
    centered_solution = [centered(value, row.Q) for value in solution]
    centered_residual = [centered(value, row.q) for value in residual]
    tampered = solution[:]
    tampered[-1] = (tampered[-1] + 1) % row.Q
    checks = {
        "exact_public_product": image == rounded,
        "tamper_breaks_exact_rounded_target": matvec(matrix, tampered, row.Q) != rounded,
        "unsigned_signature_below_s": l2(solution) <= row.s,
        "centered_signature_below_s": l2(centered_solution) <= row.s,
        "unsigned_signature_below_displayed_norm": l2(solution) <= row.displayed_y,
        "unsigned_residual_below_displayed_norm": l2(residual) <= row.displayed_e,
        "unsigned_residual_below_paper_floor": l2(residual) <= math.sqrt(row.n) * row.B * row.s,
        "centered_residual_below_paper_floor": l2(centered_residual) <= math.sqrt(row.n) * row.B * row.s,
        "residual_coefficients_bounded": max(residual) <= row.B - 1,
    }
    if not all(checks.values()):
        raise AssertionError(f"independent checks failed: {checks}")
    positive = {
        "row": row.name,
        "seed": positive_seed,
        "status": "INDEPENDENT_FRESH_MESSAGE_FORGERY_ACCEPTED",
        "message": message,
        "compressed_ahat_sha256": matrix_digest(matrix),
        "signature_norm_unsigned": l2(solution),
        "signature_norm_centered": l2(centered_solution),
        "residual_norm_unsigned": l2(residual),
        "residual_norm_centered": l2(centered_residual),
        "max_unsigned_residual": max(residual),
        "checks": checks,
    }
    singular_matrix = make_block(row, singular_seed)
    if solve_binary(singular_matrix, [0] * row.n) is not None:
        raise AssertionError("singular control unexpectedly invertible")
    negative = {
        "row": row.name,
        "seed": singular_seed,
        "status": "EXPECTED_SINGULAR_CONTROL_REJECTED",
        "compressed_ahat_sha256": matrix_digest(singular_matrix),
    }
    return positive, negative


def run() -> dict[str, object]:
    cases: list[dict[str, object]] = []
    for row in ROWS:
        cases.extend(run_row(row))
    return {
        "implementation": "independent; imports no primary attack module",
        "rows": [row.name for row in ROWS],
        "signing_queries": 0,
        "honest_key_success_probability": math.prod(
            1.0 - 2.0 ** (-i) for i in range(1, 2049)
        ),
        "cases": cases,
        "status": "PASS",
    }
