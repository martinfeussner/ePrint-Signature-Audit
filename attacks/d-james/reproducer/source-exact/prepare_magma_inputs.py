#!/usr/bin/env python3
"""Convert the strict zero-target public input to Magma literals."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path


SOURCE_COMMIT = "4328ab366c066554094033297eb1ef3ec8b21c6f"
PROFILE = "d-james-128-q5"


def ml(values) -> str:
    return "[" + ",".join(str(int(v)) for v in values) + "]"


def write_exclusive(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
            handle.write(text)
    finally:
        os.close(fd)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("public_input")
    parser.add_argument("public_data")
    parser.add_argument("pencil_data")
    args = parser.parse_args()
    source_path = Path(args.public_input)
    src = json.loads(source_path.read_text(encoding="utf-8"))
    dims = src["dimensions"]
    q, n, m, ny = (int(dims[k]) for k in ("q", "n", "m", "ny"))
    if (q, n, m, ny) != (5, 94, 73, 111):
        raise SystemExit("unexpected dimensions")
    if src.get("target") != {
        "repository": "mjosaarinen/xdjames",
        "source_commit": SOURCE_COMMIT,
        "profile": PROFILE,
        "endpoint": "homogeneous-zero",
    }:
        raise SystemExit("unexpected source target")
    if src.get("fixed_rhs") != [0] * m:
        raise SystemExit("attacker input is not the homogeneous zero endpoint")
    aa = src["aa"]["coefficient_vectors"]
    public_flat = src["ab"]["y_slices"]
    messages = {entry["label"]: entry for entry in src["message_hashes"]}
    if set(messages) != {"fresh", "changed"}:
        raise SystemExit("unexpected message fixtures")

    lines = [
        f"q := {q};",
        f"extension_degree := {n};",
        f"code_length := {m};",
        f"public_dimension := {ny};",
        f'source_commit := "{SOURCE_COMMIT}";',
        f'source_profile := "{PROFILE}";',
        "AAUpper := [",
    ]
    lines.extend(
        "  " + ml(row) + ("," if i + 1 < len(aa) else "") for i, row in enumerate(aa)
    )
    lines.extend(["] ;", "PublicFlat := ["])
    lines.extend(
        "  " + ml(row) + ("," if i + 1 < len(public_flat) else "")
        for i, row in enumerate(public_flat)
    )
    lines.extend(
        [
            "];",
            f"FixedTarget := {ml(src['fixed_rhs'])};",
            f'FreshMessageHex := "{messages["fresh"]["message_hex"]}";',
            f'ChangedMessageHex := "{messages["changed"]["message_hex"]}";',
            "FreshHashes := [",
        ]
    )
    fresh = messages["fresh"]["salts"]
    lines.extend(
        "  " + ml(row) + ("," if i + 1 < len(fresh) else "")
        for i, row in enumerate(fresh)
    )
    lines.extend(["];", "ChangedHashes := ["])
    changed = messages["changed"]["salts"]
    lines.extend(
        "  " + ml(row) + ("," if i + 1 < len(changed) else "")
        for i, row in enumerate(changed)
    )
    lines.extend(
        [
            "];",
            f'public_input_sha256 := "{hashlib.sha256(source_path.read_bytes()).hexdigest()}";',
        ]
    )
    write_exclusive(Path(args.public_data), "\n".join(lines) + "\n")

    pencil_lines = ["F := GF(5);"]
    for col in range(3):
        values = [public_flat[s][i * m + col] for s in range(ny) for i in range(n)]
        pencil_lines.append(f"A{col} := Matrix(F,{ny},{n},{ml(values)});")
    write_exclusive(Path(args.pencil_data), "\n".join(pencil_lines) + "\n")
    print("wrote Magma inputs from public coefficients only; target is homogeneous zero")


if __name__ == "__main__":
    main()

