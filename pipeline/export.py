"""Export training-ready datasets (JSONL, CSV summary, splits)."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pandas as pd

from config import RANDOM_SEED, TRAIN_VAL_TEST_SPLIT, TRAINING_DIR


def _flatten_for_csv(record: dict[str, Any]) -> dict[str, Any]:
    cve = record.get("cve", {})
    first_exploit = record.get("exploits", [{}])[0] if record.get("exploits") else {}
    return {
        "cve_id": record.get("cve_id"),
        "has_exploit": record.get("has_exploit"),
        "exploit_count": record.get("exploit_count"),
        "published": cve.get("published"),
        "description": cve.get("description"),
        "cwe_ids": ";".join(cve.get("cwe_ids", [])),
        "primary_cvss_score": record.get("primary_cvss_score"),
        "cvss_v31_severity": cve.get("cvss_v31_severity"),
        "first_edb_id": first_exploit.get("edb_id"),
        "first_exploit_type": first_exploit.get("type"),
        "first_exploit_platform": first_exploit.get("platform"),
        "first_exploit_verified": first_exploit.get("verified"),
    }


def _split_records(
    records: list[dict[str, Any]],
    ratios: tuple[float, float, float] = TRAIN_VAL_TEST_SPLIT,
) -> dict[str, list[dict[str, Any]]]:
    rng = random.Random(RANDOM_SEED)
    shuffled = records.copy()
    rng.shuffle(shuffled)

    n = len(shuffled)
    train_end = int(n * ratios[0])
    val_end = train_end + int(n * ratios[1])

    return {
        "train": shuffled[:train_end],
        "val": shuffled[train_end:val_end],
        "test": shuffled[val_end:],
    }


def _write_jsonl(records: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def run_export(enriched_path: Path, output_dir: Path | None = None) -> dict[str, Any]:
    output_dir = output_dir or TRAINING_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = json.loads(
        enriched_path.read_text(encoding="utf-8")
    )

    # Full dataset
    jsonl_path = output_dir / "cve_exploit_dataset.jsonl"
    _write_jsonl(records, jsonl_path)

    # Flat CSV for quick analysis / tabular models
    csv_path = output_dir / "cve_exploit_summary.csv"
    pd.DataFrame([_flatten_for_csv(r) for r in records]).to_csv(
        csv_path, index=False, encoding="utf-8"
    )

    # Positive-only subset (CVEs with at least one exploit)
    positive = [r for r in records if r.get("has_exploit")]
    positive_path = output_dir / "cve_exploit_positive.jsonl"
    _write_jsonl(positive, positive_path)

    # Train / val / test splits (stratified by presence is optional; simple random here)
    splits = _split_records(records)
    split_stats: dict[str, Any] = {}
    for name, subset in splits.items():
        split_path = output_dir / f"{name}.jsonl"
        _write_jsonl(subset, split_path)
        split_stats[name] = {
            "total": len(subset),
            "with_exploit": sum(1 for r in subset if r.get("has_exploit")),
        }

    stats = {
        "total_cves": len(records),
        "cves_with_exploit": len(positive),
        "cves_without_exploit": len(records) - len(positive),
        "exploit_coverage_pct": round(100 * len(positive) / max(len(records), 1), 2),
        "splits": split_stats,
        "outputs": {
            "full_jsonl": str(jsonl_path),
            "summary_csv": str(csv_path),
            "positive_jsonl": str(positive_path),
            "train": str(output_dir / "train.jsonl"),
            "val": str(output_dir / "val.jsonl"),
            "test": str(output_dir / "test.jsonl"),
        },
    }

    stats_path = output_dir / "dataset_stats.json"
    stats_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")

    print(
        f"[Export] {stats['total_cves']} CVEs, "
        f"{stats['cves_with_exploit']} with exploits "
        f"({stats['exploit_coverage_pct']}%)"
    )
    print(f"[Export] Training files written to {output_dir}")
    return stats
