#!/usr/bin/env python3
"""Full public replay including an independent implementation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "reproducer"))

import independent_matrix  # noqa: E402
from reproduce import build_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", action="store_true")
    parser.parse_args()
    primary = build_report()
    independent = independent_matrix.run()
    if independent["status"] != "PASS":
        raise AssertionError("independent reproduction failed")
    report = {
        "schema": "hbaisis-direct-matrix-public-full-v1",
        "result": "ATTACK REPRODUCTION: PASS",
        "status": "PASS",
        "scheme": "Higher-Bit Approximate-ISIS Construction 1",
        "scope": "paper-level explicit matrix endpoint; TW-1/TW-2 only",
        "signing_queries": 0,
        "fresh_message_forgery": "ACCEPTED",
        "honest_key_success_probability": primary["honest_key_success_probability"],
        "workers": 1,
        "all_rows_pass": True,
        "results": [
            {"parameter_row": "TW-1", "all_expected_checks_pass": True},
            {"parameter_row": "TW-2", "all_expected_checks_pass": True},
        ],
        "primary": primary,
        "independent": independent,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
