#!/usr/bin/env python3
"""Validate the promoted Higher-Bit Approximate-ISIS package."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def digest(path: str) -> str:
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"PACKAGE VALIDATION: FAIL: {message}")


def main() -> int:
    metadata = json.loads((ROOT / "metadata.json").read_text(encoding="utf-8"))
    quick = json.loads((ROOT / "reference-output.json").read_text(encoding="utf-8"))
    full = json.loads((ROOT / "all-rows-reference-output.json").read_text(encoding="utf-8"))
    rows = json.loads((ROOT / "affected-rows.json").read_text(encoding="utf-8"))
    tex = (ROOT / "paper/attack.tex").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    require(metadata["eprint_id"] == "2022/1144", "wrong target")
    require(metadata["layer"] == "design", "wrong attack layer")
    require(metadata["full_scale"] is True, "full_scale must be true")
    require(metadata["signing_queries"] == 0, "signing-query count")
    require(metadata["workers"] == 1, "worker count")
    require(metadata["independent_reproduction"] is True, "independent pass")
    require(metadata["prior_public_attack_located"] is False, "history status")
    require(metadata["publication_status"] == "VERIFIED_ATTACK", "publication status")
    require(metadata["attack_counted"] is True, "count flag")
    require(metadata["counts_as_verified_attack"] is True, "verified count flag")
    require(metadata["verified_attack"] is True, "verified flag")
    require(metadata["conditional_finding"] is False, "conditional flag")
    require(metadata["candidate_only"] is False, "candidate flag")
    require(metadata["attack_history_checked_at"] == "2026-12-01", "history date")
    require(metadata["attack_paper_authors"] == ["Martin Feussner"], "byline")
    require(
        metadata["attack_paper_affiliation"] == "Selmer Center, University of Bergen",
        "affiliation",
    )
    require(metadata["attack_paper_contact"] == "martin.feussner@uib.no", "contact")

    pins = {
        "reproducer_sha256": "reproduce.py",
        "independent_reproducer_sha256": "reproduce-all-rows.py",
        "primary_core_sha256": "reproducer/direct_matrix.py",
        "independent_core_sha256": "reproducer/independent_matrix.py",
        "reference_output_sha256": "reference-output.json",
        "all_rows_reference_output_sha256": "all-rows-reference-output.json",
        "attack_paper_sha256": "paper/attack.pdf",
        "attack_paper_source_sha256": "paper/attack.tex",
        "attack_paper_makefile_sha256": "paper/Makefile",
        "package_makefile_sha256": "Makefile",
        "readme_sha256": "README.md",
    }
    for field, path in pins.items():
        require(metadata[field] == digest(path), f"hash mismatch for {path}")
    require(
        metadata["historical_reassessment"]["historical_quick_fixture_sha256"]
        == digest("historical-conditional-reference-output.json"),
        "historical quick fixture",
    )
    require(
        metadata["historical_reassessment"]["historical_full_fixture_sha256"]
        == digest("historical-conditional-all-rows-reference-output.json"),
        "historical full fixture",
    )

    require(quick["status"] == "PASS", "quick status")
    require(quick["result"] == "ATTACK REPRODUCTION: PASS", "quick banner")
    require(quick["signing_queries"] == 0 and quick["workers"] == 1, "quick resources")
    require(quick["all_rows_pass"] is True, "quick row status")
    require(len(quick["results"]) == 2, "quick row count")
    require(all(quick["checks"].values()), "quick checks")
    positive = [case for case in quick["cases"] if "FORGERY_ACCEPTED" in case["status"]]
    singular = [case for case in quick["cases"] if "SINGULAR" in case["status"]]
    require(len(positive) == 2 and len(singular) == 2, "quick positive/control count")
    require(all(all(case["checks"].values()) for case in positive), "positive checks")

    require(full["status"] == "PASS", "full status")
    require(full["result"] == "ATTACK REPRODUCTION: PASS", "full banner")
    require(full["all_rows_pass"] is True, "full row status")
    require(full["independent"]["status"] == "PASS", "independent status")
    independent_positive = [
        case for case in full["independent"]["cases"] if "FORGERY_ACCEPTED" in case["status"]
    ]
    independent_singular = [
        case for case in full["independent"]["cases"] if "SINGULAR" in case["status"]
    ]
    require(
        len(independent_positive) == 2 and len(independent_singular) == 2,
        "independent positive/control count",
    )
    require(
        all(all(case["checks"].values()) for case in independent_positive),
        "independent checks",
    )
    require(len(rows["rows"]) == 2 and rows["excluded_row"]["id"] == "TW-3", "row scope")

    disclosure = "This audit used the OpenAI model Daybreak Blue at the ultra reasoning level."
    acknowledgement = (
        "\\section*{Acknowledgements}\n"
        "The computations were performed on the Norwegian Research and Education "
        "Cloud (NREC), using resources provided by the University of Bergen and "
        "the University of Oslo."
    )
    require(tex.count(disclosure) == 1, "Daybreak disclosure")
    require("OpenAI Codex generated and selected this paper's title" in tex, "title disclosure")
    require(acknowledgement in tex, "exact NREC acknowledgement")
    require("TW-3 is not claimed" in tex, "TW-3 scope")
    require("No prior public attack" in tex and "1 December 2026" in tex, "history wording")
    require("`VERIFIED_ATTACK`" in readme, "landing classification")
    require("historical-conditional-reference-output.json" in readme, "historical evidence link")
    require("TW-3 is not claimed" in readme, "landing TW-3 scope")

    print("PACKAGE VALIDATION: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
