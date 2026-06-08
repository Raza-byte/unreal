"""Fetch CVE records from the NVD API 2.0 and normalize them for matching."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import requests

from config import (
    NVD_API_BASE,
    NVD_API_KEY,
    NVD_PARSED_DIR,
    NVD_RAW_DIR,
    NVD_REQUEST_DELAY_SEC,
    NVD_RESULTS_PER_PAGE,
    LOOKBACK_DAYS,
    date_window,
    ensure_dirs,
    nvd_timestamp,
)


def _headers() -> dict[str, str]:
    if NVD_API_KEY:
        return {"apiKey": NVD_API_KEY}
    return {}


def fetch_cves(
    days: int | None = None,
    raw_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Download CVEs published in the last `days` days (paginated)."""
    ensure_dirs()
    raw_dir = raw_dir or NVD_RAW_DIR
    raw_dir.mkdir(parents=True, exist_ok=True)

    start, end = date_window(days)
    all_vulnerabilities: list[dict[str, Any]] = []
    start_index = 0
    page = 0

    while True:
        params = {
            "pubStartDate": nvd_timestamp(start),
            "pubEndDate": nvd_timestamp(end),
            "resultsPerPage": NVD_RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        response = requests.get(
            NVD_API_BASE,
            params=params,
            headers=_headers(),
            timeout=120,
        )
        response.raise_for_status()
        payload = response.json()

        raw_path = raw_dir / f"nvd_page_{page:03d}.json"
        raw_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        batch = payload.get("vulnerabilities", [])
        all_vulnerabilities.extend(batch)

        total = payload.get("totalResults", 0)
        returned = payload.get("resultsPerPage", len(batch))
        start_index = payload.get("startIndex", 0) + returned

        print(
            f"[NVD] page {page}: fetched {len(batch)} "
            f"(total so far {len(all_vulnerabilities)}/{total})"
        )

        if start_index >= total or not batch:
            break

        page += 1
        time.sleep(NVD_REQUEST_DELAY_SEC)

    return all_vulnerabilities


def _english_description(cve_block: dict[str, Any]) -> str:
    for entry in cve_block.get("descriptions", []):
        if entry.get("lang") == "en":
            return entry.get("value", "").strip()
    descriptions = cve_block.get("descriptions", [])
    return descriptions[0].get("value", "").strip() if descriptions else ""


def _cvss_metrics(cve_block: dict[str, Any]) -> dict[str, Any]:
    metrics: dict[str, Any] = {
        "cvss_v31_score": None,
        "cvss_v31_vector": None,
        "cvss_v31_severity": None,
        "cvss_v30_score": None,
        "cvss_v30_vector": None,
        "cvss_v40_score": None,
        "cvss_v40_vector": None,
    }

    for key, prefix in (
        ("cvssMetricV31", "cvss_v31"),
        ("cvssMetricV30", "cvss_v30"),
        ("cvssMetricV40", "cvss_v40"),
    ):
        for metric in cve_block.get("metrics", {}).get(key, []):
            data = metric.get("cvssData", {})
            metrics[f"{prefix}_score"] = data.get("baseScore")
            metrics[f"{prefix}_vector"] = data.get("vectorString")
            if prefix == "cvss_v31":
                metrics["cvss_v31_severity"] = data.get("baseSeverity")
            break

    return metrics


def _weaknesses(cve_block: dict[str, Any]) -> list[str]:
    cwe_ids: list[str] = []
    for weakness in cve_block.get("weaknesses", []):
        for desc in weakness.get("description", []):
            value = desc.get("value", "")
            if value.startswith("CWE-"):
                cwe_ids.append(value)
    return sorted(set(cwe_ids))


def _references(cve_block: dict[str, Any]) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    for ref in cve_block.get("references", []):
        url = ref.get("url", "")
        if url:
            refs.append({"url": url, "source": ref.get("source", "")})
    return refs


def _configurations(cve_block: dict[str, Any]) -> list[str]:
    """Flatten CPE match strings for affected products."""
    products: list[str] = []
    for node in cve_block.get("configurations", []):
        for inner in _walk_config_nodes(node):
            criteria = inner.get("criteria", "")
            if criteria:
                products.append(criteria)
    return sorted(set(products))


def _walk_config_nodes(node: dict[str, Any]):
    if "cpeMatch" in node:
        for match in node["cpeMatch"]:
            yield match
    for child in node.get("children", []):
        yield from _walk_config_nodes(child)


def parse_cve_record(vulnerability: dict[str, Any]) -> dict[str, Any]:
    """Normalize a single NVD vulnerability object."""
    cve = vulnerability.get("cve", {})
    cve_id = cve.get("id", "")
    metrics = _cvss_metrics(cve)

    return {
        "cve_id": cve_id,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": _english_description(cve),
        "cwe_ids": _weaknesses(cve),
        "references": _references(cve),
        "affected_products": _configurations(cve),
        "vuln_status": cve.get("vulnStatus"),
        "source_identifier": cve.get("sourceIdentifier"),
        **metrics,
    }


def parse_and_save(
    vulnerabilities: list[dict[str, Any]],
    parsed_dir: Path | None = None,
) -> list[dict[str, Any]]:
    parsed_dir = parsed_dir or NVD_PARSED_DIR
    parsed_dir.mkdir(parents=True, exist_ok=True)

    records = [parse_cve_record(v) for v in vulnerabilities]
    out_path = parsed_dir / "cves_parsed.json"
    out_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"[NVD] Parsed {len(records)} CVE records -> {out_path}")
    return records


def run_fetch(days: int | None = None) -> list[dict[str, Any]]:
    days = days if days is not None else LOOKBACK_DAYS
    print(f"[NVD] Fetching CVEs published in the last {days} days...")
    vulnerabilities = fetch_cves(days=days)
    return parse_and_save(vulnerabilities)


if __name__ == "__main__":
    run_fetch()
