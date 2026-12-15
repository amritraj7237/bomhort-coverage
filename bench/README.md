# Where should the #509 distance live in ClickHouse?

[ctrl-cmf/depsurvey](https://github.com/ctrl-cmf/depsurvey) measured two options on BOMHort's own `sbom_packages` DDL:

- **A:** parallel arrays on `sbom_packages`
- **B:** one fact row per distinct PURL, joined at read time

This adds a third option and measures all three again on a different corpus:

- **C:** B, plus `sbom_signal_summary`, a table with one row per SBOM and its precomputed counts (major, minor and patch behind, not evaluated). The daily refresh rewrites it.

## Setup

- ClickHouse `24.12.6`, the image BOMHort's `docker-compose.yml` pins. One Docker container on a laptop (AMD Ryzen 7 7435HS).
- `sbom_packages` is created from BOMHort's `db/migrations/002_create_sbom_packages.up.sql`.
- The corpus is the 16 SBOMs of this repo (`results/components.csv`, 10,380 distinct PURLs). They are cloned inside ClickHouse to N SBOMs with fresh `sbom_id`s, and each clone drops a random 0–15% of its packages.
- Lookups during refresh use a hashed dictionary over `package_facts`.
- Query times are the median of 7 runs after one warm-up.
- The dashboard query asks for "SBOMs with at least one package a major behind". All three options return the same count at every size.
- The detail query lists every package of the largest SBOM together with its distance.

## Results

| SBOMs (package rows) | | A arrays | B join | C join + summary |
|---|---|---|---|---|
| 2,000 (2.5M) | added storage | 1.11 MB | 0.15 MB | 0.21 MB |
| | dashboard query | 21 ms | 267 ms | **12 ms** |
| | detail of one SBOM | 12 ms | 25 ms | 28 ms |
| | daily refresh | 8.5 s | 0 | **0.26 s** |
| 10,000 (12.4M) | added storage | 5.53 MB | 0.15 MB | 0.45 MB |
| | dashboard query | 24 ms | 910 ms | **14 ms** |
| | detail of one SBOM | 13 ms | 29 ms | 26 ms |
| | daily refresh | 33.6 s | 0 | **0.49 s** |

## Reading

- **A:** reads are fast, but every refresh rewrites every SBOM row (560 MB at 10,000 SBOMs), even when a single fact changed.
- **B:** stays tiny, but a fleet-wide filter has to join every package row, so it gets slower as the fleet grows (910 ms at 10,000).
- **C:**
  - Dashboard reads are as fast as A.
  - Storage is close to B.
  - Refresh is about 68× cheaper than A, because the summary has one row per SBOM.
  - The per-package view (an SBOM's dependency tab) joins `package_facts` for that one SBOM only, which takes 26–29 ms.
- Limits:
  - Clones compress better than a real fleet, so read the ratios, not the megabytes.
  - This is a single node.
  - C's refresh here recomputes every SBOM. Recomputing only the SBOMs that contain a changed PURL would be cheaper still.

## Run

```bash
docker run -d --name ch-bench -p 8123:8123 -e CLICKHOUSE_SKIP_USER_SETUP=1 clickhouse/clickhouse-server:24.12
python ch_bench.py /path/to/BOMHort ../results/components.csv 2000 10000
```

The script uses only the Python standard library and writes `bench_results.json`.
