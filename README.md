# unreal — CVE ↔ Exploit-DB Dataset Pipeline

A pipeline for linking **NVD vulnerabilities (CVEs)** with **known exploits** from [Exploit-DB](https://www.exploit-db.com/), built to produce training-ready datasets for security ML tasks (vulnerability detection, exploit presence classification, exploit generation/reproduction).

## What has been done so far

1. **NVD ingestion** — Fetches CVE records from the [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) for a configurable lookback window (default: last 90 days). Raw and parsed JSON are stored under `NVD/data/`.
2. **Exploit-DB indexing** — Reads local Exploit-DB metadata (`files_exploits.csv`) and builds a CVE → exploit lookup index. The Exploit-DB mirror itself is **not** included in this repo; clone it separately into `exploitDB/exploitdb/`.
3. **CVE ↔ exploit matching** — Joins NVD CVE IDs with Exploit-DB `codes` fields to link vulnerabilities to public PoCs.
4. **Enrichment & cleaning** — Normalizes descriptions, CVSS/CWE fields, deduplicates exploits, and optionally attaches exploit source code (up to 64 KB per file).
5. **Export for training** — Produces JSONL datasets, a flat CSV summary, positive-only subset, and 80/10/10 train/val/test splits under `output/training/`.

### Initial test run (90-day window)

| Metric | Value |
|--------|-------|
| CVEs fetched from NVD | 19,258 |
| CVEs matched to exploits | 31 |
| Exploit coverage (recent window) | ~0.16% |

Low coverage on recent CVEs is expected — most newly published vulnerabilities do not yet have public Exploit-DB entries.

## Project structure

```
├── config.py              # Paths, API settings, lookback window
├── pipeline.py            # Main entry point (run full pipeline)
├── requirements.txt
├── NVD/
│   ├── fetch_nvd.py       # NVD API fetch + parse
│   └── data/              # Raw + parsed CVE JSON
├── pipeline/
│   ├── load_exploits.py   # Exploit-DB CSV → CVE index
│   ├── match_cves.py      # Join NVD + exploits
│   ├── enrich.py          # Clean + attach exploit source
│   └── export.py          # JSONL / CSV / splits
└── output/
    ├── processed/         # Matched + enriched intermediates
    └── training/          # Final training files
```

## Setup

```bash
pip install -r requirements.txt
```

Clone Exploit-DB locally (required, not tracked in git):

```bash
git clone https://gitlab.com/exploit-database/exploitdb.git exploitDB/exploitdb
```

Optional: set an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) for faster fetching:

```bash
export NVD_API_KEY=your_key_here
```

## Usage

Run the full pipeline:

```bash
python pipeline.py --days 90
```

Reuse cached NVD / exploit index on subsequent runs:

```bash
python pipeline.py --skip-fetch --skip-exploit-load
```

## Training outputs

| File | Description |
|------|-------------|
| `output/training/cve_exploit_dataset.jsonl` | Full dataset (positives + negatives) |
| `output/training/cve_exploit_positive.jsonl` | CVEs with at least one linked exploit |
| `output/training/cve_exploit_summary.csv` | Flat tabular summary |
| `output/training/train.jsonl` | Training split (80%) |
| `output/training/val.jsonl` | Validation split (10%) |
| `output/training/test.jsonl` | Test split (10%) |
| `output/training/dataset_stats.json` | Coverage and split statistics |

## Next steps

- **Exploit-centric mode** — Fetch NVD details for all ~25k CVEs already indexed in Exploit-DB (much larger positive set).
- **Wider date range** — Extend beyond 90 days for more historical CVE–exploit pairs.
- **Balanced classification set** — All exploit-linked CVEs as positives + sampled negatives.
