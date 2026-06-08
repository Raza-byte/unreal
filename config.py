"""Pipeline configuration for CVE ↔ Exploit-DB dataset building."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Project roots
PROJECT_ROOT = Path(__file__).resolve().parent
NVD_DIR = PROJECT_ROOT / "NVD"
NVD_RAW_DIR = NVD_DIR / "data" / "raw"
NVD_PARSED_DIR = NVD_DIR / "data" / "parsed"
EXPLOITDB_ROOT = PROJECT_ROOT / "exploitDB" / "exploitdb"
EXPLOITS_CSV = EXPLOITDB_ROOT / "files_exploits.csv"
EXPLOITS_DIR = EXPLOITDB_ROOT / "exploits"
OUTPUT_DIR = PROJECT_ROOT / "output"
PROCESSED_DIR = OUTPUT_DIR / "processed"
TRAINING_DIR = OUTPUT_DIR / "training"

# NVD API
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
NVD_REQUEST_DELAY_SEC = 0.6 if NVD_API_KEY else 6.0
NVD_RESULTS_PER_PAGE = 2000

# Date window for initial test run (last N days published)
LOOKBACK_DAYS = int(os.environ.get("PIPELINE_LOOKBACK_DAYS", "90"))

# Enrichment
INCLUDE_EXPLOIT_SOURCE = os.environ.get("INCLUDE_EXPLOIT_SOURCE", "true").lower() == "true"
MAX_EXPLOIT_SOURCE_BYTES = int(os.environ.get("MAX_EXPLOIT_SOURCE_BYTES", "65536"))

# Export
TRAIN_VAL_TEST_SPLIT = (0.8, 0.1, 0.1)
RANDOM_SEED = 42


def date_window(days: int | None = None) -> tuple[datetime, datetime]:
    """Return UTC (start, end) for NVD pubStartDate/pubEndDate filters."""
    end = datetime.now(timezone.utc).replace(microsecond=0)
    lookback = days if days is not None else LOOKBACK_DAYS
    start = (end - timedelta(days=lookback)).replace(microsecond=0)
    return start, end


def nvd_timestamp(dt: datetime) -> str:
    """Format datetime for NVD API 2.0."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def ensure_dirs() -> None:
    for path in (
        NVD_RAW_DIR,
        NVD_PARSED_DIR,
        PROCESSED_DIR,
        TRAINING_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)
