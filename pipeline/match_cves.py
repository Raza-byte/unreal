"""Match NVD CVE records with Exploit-DB entries."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def match_cves_to_exploits(
    cve_records: list[dict[str, Any]],
    exploit_index: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []

    for cve in cve_records:
        cve_id = cve.get("cve_id", "")
        exploits = exploit_index.get(cve_id, [])
        matched.append(
            {
                "cve_id": cve_id,
                "has_exploit": bool(exploits),
                "exploit_count": len(exploits),
                "cve": cve,
                "exploits": exploits,
                "match_source": "exploitdb_codes" if exploits else None,
            }
        )

    return matched


def save_matches(matches: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(matches, indent=2), encoding="utf-8")


def run_match(
    cve_path: Path,
    exploit_index_path: Path,
    output_path: Path,
) -> list[dict[str, Any]]:
    cve_records = json.loads(cve_path.read_text(encoding="utf-8"))
    exploit_index = json.loads(exploit_index_path.read_text(encoding="utf-8"))

    matches = match_cves_to_exploits(cve_records, exploit_index)
    save_matches(matches, output_path)

    with_exploit = sum(1 for m in matches if m["has_exploit"])
    print(
        f"[Match] {len(matches)} CVEs processed, "
        f"{with_exploit} with exploits ({with_exploit / max(len(matches), 1):.1%})"
    )
    return matches
