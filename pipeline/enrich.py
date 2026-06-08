"""Enrich matched records and apply cleaning rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from config import INCLUDE_EXPLOIT_SOURCE, MAX_EXPLOIT_SOURCE_BYTES


def _read_exploit_source(file_path: str) -> str | None:
    path = Path(file_path)
    if not path.is_file():
        return None
    try:
        data = path.read_bytes()[:MAX_EXPLOIT_SOURCE_BYTES]
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def _dedupe_exploits(exploits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[int] = set()
    unique: list[dict[str, Any]] = []
    for exploit in exploits:
        edb_id = exploit.get("edb_id")
        if edb_id in seen:
            continue
        seen.add(edb_id)
        unique.append(exploit)
    return unique


def _clean_text(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(value.split())


def enrich_record(record: dict[str, Any]) -> dict[str, Any]:
    cve = record.get("cve", {})
    exploits = _dedupe_exploits(record.get("exploits", []))

    enriched_exploits: list[dict[str, Any]] = []
    for exploit in exploits:
        item = {
            "edb_id": exploit.get("edb_id"),
            "file": exploit.get("file"),
            "description": _clean_text(exploit.get("description")),
            "type": exploit.get("type"),
            "platform": exploit.get("platform"),
            "port": exploit.get("port"),
            "verified": exploit.get("verified"),
            "date_published": exploit.get("date_published"),
            "author": exploit.get("author"),
            "tags": exploit.get("tags"),
            "source_url": exploit.get("source_url"),
        }
        if INCLUDE_EXPLOIT_SOURCE:
            item["exploit_source"] = _read_exploit_source(exploit.get("file_path", ""))
        enriched_exploits.append(item)

    primary_cvss = (
        cve.get("cvss_v31_score")
        or cve.get("cvss_v30_score")
        or cve.get("cvss_v40_score")
    )

    return {
        "cve_id": record.get("cve_id"),
        "has_exploit": bool(enriched_exploits),
        "exploit_count": len(enriched_exploits),
        "primary_cvss_score": primary_cvss,
        "cve": {
            "cve_id": cve.get("cve_id"),
            "published": cve.get("published"),
            "last_modified": cve.get("last_modified"),
            "description": _clean_text(cve.get("description")),
            "cwe_ids": cve.get("cwe_ids", []),
            "affected_products": cve.get("affected_products", []),
            "references": cve.get("references", []),
            "vuln_status": cve.get("vuln_status"),
            "cvss_v31_score": cve.get("cvss_v31_score"),
            "cvss_v31_severity": cve.get("cvss_v31_severity"),
            "cvss_v31_vector": cve.get("cvss_v31_vector"),
        },
        "exploits": enriched_exploits,
        "match_source": record.get("match_source"),
    }


def run_enrich(input_path: Path, output_path: Path) -> list[dict[str, Any]]:
    records = json.loads(input_path.read_text(encoding="utf-8"))
    enriched = [enrich_record(r) for r in records]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(enriched, indent=2), encoding="utf-8")
    print(f"[Enrich] Wrote {len(enriched)} enriched records -> {output_path}")
    return enriched
