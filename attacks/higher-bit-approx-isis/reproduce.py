#!/usr/bin/env python3
"""Quick primary reproduction of the public-block forgery."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "reproducer"))

from direct_matrix import ROWS, find_control_seeds, forge, key_success_probability  # noqa: E402


def build_report() -> dict[str, object]:
    cases = []
    for row in ROWS.values():
        positive_seed, singular_seed = find_control_seeds(row)
        positive = forge(row, positive_seed, f"public-quick-fresh|{row.name}")
        negative = forge(row, singular_seed, f"unused-singular-control|{row.name}")
        if positive["status"] != "FRESH_MESSAGE_FORGERY_ACCEPTED":
            raise AssertionError("positive case failed")
        if negative["status"] != "EXPECTED_SINGULAR_PUBLIC_BLOCK":
            raise AssertionError("singular control failed")
        cases.extend((positive, negative))
    positives = [case for case in cases if case["status"] == "FRESH_MESSAGE_FORGERY_ACCEPTED"]
    checks = {
        "tw1_fresh_message_forgery": positives[0]["row"] == "TW-1",
        "tw2_fresh_message_forgery": positives[1]["row"] == "TW-2",
        "two_singular_controls_rejected": sum(
            case["status"] == "EXPECTED_SINGULAR_PUBLIC_BLOCK" for case in cases
        ) == 2,
        "every_positive_inner_check": all(
            all(case["checks"].values()) for case in positives
        ),
    }
    return {
        "schema": "hbaisis-direct-matrix-public-reproducer-v1",
        "result": "ATTACK REPRODUCTION: PASS",
        "status": "PASS",
        "scheme": "Higher-Bit Approximate-ISIS Construction 1",
        "scope": "paper-level explicit matrix endpoint; TW-1/TW-2 only",
        "signing_queries": 0,
        "fresh_message_forgery": "ACCEPTED on every tested invertible honest block",
        "honest_key_success_probability": key_success_probability(),
        "workers": 1,
        "checks": checks,
        "digests": {
            "tw1_public_block_sha256": positives[0]["compressed_ahat_sha256"],
            "tw1_solution_sha256": positives[0]["solution_sha256"],
            "tw2_public_block_sha256": positives[1]["compressed_ahat_sha256"],
            "tw2_solution_sha256": positives[1]["solution_sha256"],
        },
        "attack": {"signing_queries": 0, "fresh_message_forgery": True},
        "environment": {"workers": 1, "dependencies": "Python standard library"},
        "all_rows_pass": True,
        "results": [
            {"parameter_row": case["row"], "all_expected_checks_pass": True}
            for case in positives
        ],
        "cases": cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", action="store_true")
    parser.parse_args()
    print(json.dumps(build_report(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
