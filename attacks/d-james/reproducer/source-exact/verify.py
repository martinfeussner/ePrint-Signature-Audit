#!/usr/bin/env python3
"""Public-only verification against the unchanged cited xdjames source."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = HERE / "upstream/djames-py"
SOURCE_COMMIT = "4328ab366c066554094033297eb1ef3ec8b21c6f"
SOURCE_TREE = "14b0c18bf0028f0b6b6d4bc595d44157ff8f51d1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_bundled_source() -> None:
    manifest = HERE / "UPSTREAM_FILES.sha256"
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        path = HERE / "upstream" / name
        if not path.is_file() or sha256_bytes(path.read_bytes()) != digest:
            raise SystemExit(f"bundled source mismatch: {name}")


verify_bundled_source()
sys.path.insert(0, str(SOURCE))

from djames import params, scheme  # noqa: E402
from djames.symmetric import hash_message  # noqa: E402


def parse_signature(path: Path) -> tuple[list[int], int]:
    transcript = path.read_text(encoding="utf-8").replace("\\\n", "")
    match = re.search(
        r"forged_signature_fq=\[(.*?)\]\s*public_fixed_rhs_accept=true",
        transcript,
        re.S,
    )
    salt = re.search(r"fresh_message_hex=[0-9a-f]+\s+salt=(\d+)", transcript)
    if not match or not salt:
        raise SystemExit("successful signature record missing")
    return [int(x) for x in re.findall(r"\d+", match.group(1))], int(salt.group(1))


def public_key_from_input(P, obj):
    W = scheme._pk_space(P)
    aa = [W.from_list([int(x) for x in row]) for row in obj["aa"]["coefficient_vectors"]]
    slices = obj["ab"]["y_slices"]
    ab = []
    for i in range(P.n):
        for s in range(P.ny):
            row = slices[s][i * P.m:(i + 1) * P.m]
            ab.append(W.from_list([int(x) for x in row]))
    return scheme.PublicKey(P, W, aa, ab)


def accepting_salts(P, pk, message: bytes, digits: list[int]) -> list[int]:
    accepted = []
    for salt in range(scheme.MAX_SALT):
        y = hash_message(message, salt, P.ny, P.q)
        if pk.W.is_zero(scheme._evaluate(P, pk, digits, y)):
            accepted.append(salt)
    return accepted


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--public-input", default=str(HERE / "public-attacker-input.json"))
    parser.add_argument("--attack-results", default=str(HERE / "reference-attack-results.txt"))
    parser.add_argument("--output")
    args = parser.parse_args()

    public_path = Path(args.public_input)
    result_path = Path(args.attack_results)
    obj = json.loads(public_path.read_text(encoding="utf-8"))
    P = params.get("d-james-128-q5")
    if obj["dimensions"] != {"q": 5, "n": 94, "m": 73, "ny": 111}:
        raise SystemExit("wrong endpoint dimensions")
    if obj["fixed_rhs"] != [0] * P.m:
        raise SystemExit("input is not the exact homogeneous source endpoint")
    target = obj.get("target", {})
    if target.get("source_commit") != SOURCE_COMMIT or target.get("endpoint") != "homogeneous-zero":
        raise SystemExit("wrong cited-source target")

    fixtures = {entry["label"]: entry for entry in obj["message_hashes"]}
    fresh = bytes.fromhex(fixtures["fresh"]["message_hex"])
    changed = bytes.fromhex(fixtures["changed"]["message_hex"])
    digits, claimed_salt = parse_signature(result_path)
    if len(digits) != P.n or not any(digits) or any(x < 0 or x >= P.q for x in digits):
        raise SystemExit("invalid recovered signature digits")

    pk = public_key_from_input(P, obj)
    pk_bytes = pk.to_bytes()
    sig = scheme.encode_signature(P, digits)
    decoded = scheme.decode_signature(P, sig)
    fresh_salts = accepting_salts(P, pk, fresh, digits)
    changed_salts = accepting_salts(P, pk, changed, digits)

    mutated = digits[:]
    mutated[0] = (mutated[0] + 1) % P.q
    mutated_sig = scheme.encode_signature(P, mutated)
    zero_sig = scheme.encode_signature(P, [0] * P.n)

    record = {
        "schema": "djames-xdjames-exact-endpoint-verification-v1",
        "source_commit": SOURCE_COMMIT,
        "profile": P.name,
        "public_input_sha256": sha256_bytes(public_path.read_bytes()),
        "public_key_bytes": len(pk_bytes),
        "public_key_sha256": sha256_bytes(pk_bytes),
        "signature_bytes": len(sig),
        "signature_sha256": sha256_bytes(sig),
        "signature_hex": sig.hex(),
        "signature_nonzero": any(digits),
        "canonical_roundtrip": decoded == digits,
        "claimed_salt": claimed_salt,
        "fresh_accepting_salts": fresh_salts,
        "changed_accepting_salts": changed_salts,
        "unchanged_source_verify_fresh": scheme.verify(P, pk, fresh, sig),
        "unchanged_source_verify_changed": scheme.verify(P, pk, changed, sig),
        "unchanged_source_verify_mutated": scheme.verify(P, pk, fresh, mutated_sig),
        "unchanged_source_verify_zero": scheme.verify(P, pk, fresh, zero_sig),
        "unchanged_source_verify_malformed": scheme.verify(P, pk, fresh, sig + b"\x00"),
        "signing_function_called": False,
        "secret_key_or_seed_loaded": False,
    }
    record["pass"] = (
        record["signature_nonzero"]
        and record["canonical_roundtrip"]
        and fresh_salts == [claimed_salt] == [1]
        and not changed_salts
        and record["unchanged_source_verify_fresh"]
        and not record["unchanged_source_verify_changed"]
        and not record["unchanged_source_verify_mutated"]
        and not record["unchanged_source_verify_zero"]
        and not record["unchanged_source_verify_malformed"]
    )
    rendered = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    print(json.dumps(record, sort_keys=True))
    if not record["pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
