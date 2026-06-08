"""Convenience wrapper: fetch and parse NVD CVEs for the configured lookback window."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from NVD.fetch_nvd import run_fetch  # noqa: E402

if __name__ == "__main__":
    run_fetch()
