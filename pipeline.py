#!/usr/bin/env python3
"""End-to-end CVE ↔ Exploit-DB dataset pipeline."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow imports from project root
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import (  # noqa: E402
    LOOKBACK_DAYS,
    NVD_PARSED_DIR,
    PROCESSED_DIR,
    TRAINING_DIR,
    ensure_dirs,
)
from NVD.fetch_nvd import run_fetch  # noqa: E402
from pipeline.enrich import run_enrich  # noqa: E402
from pipeline.export import run_export  # noqa: E402
from pipeline.load_exploits import run_load  # noqa: E402
from pipeline.match_cves import run_match  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a CVE ↔ Exploit-DB dataset for model training."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=LOOKBACK_DAYS,
        help=f"NVD lookback window in days (default: {LOOKBACK_DAYS})",
    )
    parser.add_argument(
        "--skip-fetch",
        action="store_true",
        help="Skip NVD API fetch; reuse parsed CVE JSON if present.",
    )
    parser.add_argument(
        "--skip-exploit-load",
        action="store_true",
        help="Skip Exploit-DB index rebuild; reuse cached index if present.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ensure_dirs()

    cve_parsed_path = NVD_PARSED_DIR / "cves_parsed.json"
    exploit_index_path = PROCESSED_DIR / "exploit_cve_index.json"
    matched_path = PROCESSED_DIR / "cve_exploit_matched.json"
    enriched_path = PROCESSED_DIR / "cve_exploit_enriched.json"

    print("=" * 60)
    print("CVE <-> Exploit-DB Dataset Pipeline")
    print("=" * 60)

    # Step 1: Fetch NVD CVE data
    if args.skip_fetch and cve_parsed_path.is_file():
        print(f"[NVD] Skipping fetch, using {cve_parsed_path}")
    else:
        run_fetch(days=args.days)

    # Step 2: Load / index Exploit-DB
    if args.skip_exploit_load and exploit_index_path.is_file():
        print(f"[Exploit-DB] Skipping reload, using {exploit_index_path}")
    else:
        run_load(exploit_index_path)

    # Step 3: Match
    run_match(cve_parsed_path, exploit_index_path, matched_path)

    # Step 4: Enrich & clean
    run_enrich(matched_path, enriched_path)

    # Step 5: Export for training
    stats = run_export(enriched_path, TRAINING_DIR)

    print("=" * 60)
    print("Pipeline complete.")
    print(f"  Total CVEs:          {stats['total_cves']}")
    print(f"  With exploits:       {stats['cves_with_exploit']}")
    print(f"  Without exploits:    {stats['cves_without_exploit']}")
    print(f"  Coverage:            {stats['exploit_coverage_pct']}%")
    print(f"  Training JSONL:      {stats['outputs']['full_jsonl']}")
    print("=" * 60)


if __name__ == "__main__":
    main()
