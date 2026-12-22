# HTTP Broken-Link False-Positive & WordPress Scale Benchmark (v2.0)

Standalone, reproducible benchmarks maintained with zero external Python dependencies (`urllib` / stdlib only) plus a real WordPress 7.2 + MariaDB scale harness:

1. **Benchmark v2.0 — 200-URL Public Multi-Category Corpus** (`corpus_v2_200.json` + `benchmark_v2.py` → [`results/v2_200_summary.json`](results/v2_200_summary.json) & [`results/v2_200_results.csv`](results/v2_200_results.csv))
2. **WordPress 7.2 + MariaDB Local Scale, Memory & DB Footprint** (`scripts/wp_scale_benchmark.sh` → [`results/wp_scale_v140.json`](results/wp_scale_v140.json)) for **LinkGauge v1.4.0** at **1,000** and **10,000** unique links
3. **Benchmark v1.1 — Original 20-URL Stress Corpus** (`urls.json` + `benchmark.py` → [`results/latest.json`](results/latest.json), preserved intact for backwards compatibility)

---

## 1. Benchmark v2.0 — 200-URL Public Corpus (2026-12-22 UTC)

Recorded in [`results/v2_200_summary.json`](results/v2_200_summary.json) and raw per-URL [`results/v2_200_results.csv`](results/v2_200_results.csv) against [`corpus_v2_200.json`](corpus_v2_200.json) (200 strictly unique public URLs: 40 WAF/bot-walled live pages, 20 HEAD-restricted live pages, 70 standard live pages, 20 canonical redirects, 30 confirmed dead `404`/`410`/RFC-2606 `.invalid` controls, and 20 deterministic `5xx`/`408` temporary-error controls; all 3 tracks sent the exact same User-Agent `WPLinkProbeBenchmark/2.0 (+https://linkgauge.onesmallif.com/)`, wall time `73.94s`):

| Metric | Track 1: Naive Binary HEAD | Track 2: Legacy 2-State Local Model | Track 3: LinkGauge v1.4.0 4-State Triage |
| :--- | ---: | ---: | ---: |
| Live URLs falsely marked broken (`150` live URLs) | **47 / 150 (31.33%)** | **30 / 150 (20.00%)** | **0 / 150 (0.00%)** |
| Live URLs recovered to HTTP 200 via `Range GET` / `405 GET` | 0 | 17 | **24** (17 Amazon `405` + 7 `403 → 200`) |
| Live URLs quarantined in `bot_blocked` (manual review) | 0 | 0 | **23** |
| Temporary errors isolated (`20` deterministic `5xx`/`408`) | 0 / 20 (`100%` false broken) | 0 / 20 (`100%` false broken) | **20 / 20 (100.00%, 0 false broken)** |
| Total false broken across all non-dead URLs (`170` URLs) | **67 / 170 (39.41%)** | **50 / 170 (29.41%)** | **0 / 170 (0.00%)** |
| Durable dead controls caught (`30` `404`/`410`/NXDOMAIN) | 30 / 30 (100.00%) | 30 / 30 (100.00%) | **30 / 30 (100.00%, 2-strike verified)** |

### Track Definitions (Transparent & Algorithmic)
- **Track 1 (Naive Binary HEAD)**: Single `HEAD` probe; any non-2xx outcome (after redirects) or transport error is flagged broken.
- **Track 2 (Legacy 2-State Local Checker Model)**: Algorithmic model of legacy binary local checkers (`HEAD` with `GET` fallback on `405` only; treats `401/403/408/429/5xx/999` and transient errors as broken/warning without WAF quarantine or temporary-error separation). **Note**: This models documented HTTP classification rules; it does not execute third-party cloud SaaS scanners.
- **Track 3 (LinkGauge v1.4.0 4-State Triage)**: `HEAD` → bounded `Range: bytes=0-8191` `GET` fallback, 2-strike durable dead confirmation (`404`/`410`/confirmed NXDOMAIN only), `bot_blocked` quarantine (`401/403/407/409/429/451/999` + explicit WAF challenges), and dedicated `temporary_error` isolation (`500..599`, `408`, timeouts, TLS, transient DNS — never promoted to `verified_broken`).

---

## 2. Real WordPress 7.2 + MariaDB Local Scale & Footprint (LinkGauge v1.4.0)

Recorded in [`results/wp_scale_v140.json`](results/wp_scale_v140.json) on real **WordPress 7.2**, **PHP 8.6.0**, and **MariaDB 13.1.2** running **LinkGauge v1.4.0** locally via [`scripts/wp_scale_benchmark.sh`](scripts/wp_scale_benchmark.sh):

| Scale Tier | Indexing Wall Time | Peak PHP Memory | 15-URL DB Write Overhead | Builder Preview Query | `oslg_links` | `oslg_instances` | `oslg_undo_log` (100 Edits) | **3-Table Total** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1,000 unique links** (200 posts) | **1.02 s** (`981/s`) | **40 MB** | 7.22 ms | 8.07 ms | 0.52 MB (1,000 rows) | 0.44 MB (1,000 rows) | 0.30 MB (100 rows) | **1.25 MB** |
| **10,000 unique links** (1,000 posts) | **9.05 s** (`1,105/s`) | **44 MB** | 5.26 ms | 9.04 ms | 5.98 MB (10,000 rows) | 3.30 MB (10,000 rows) | 0.31 MB (100 rows) | **9.59 MB** |

> **Scope note**: Batch-15 timing isolates pure PHP classification + MariaDB write overhead excluding remote network RTT; real-world remote scan wall time scales linearly with the configured per-domain rate limit (`1.5s/host` default) and bounded `18s` per-tick cron budget.

---

## 3. Original v1.1 20-URL Stress Run (2026-12-19 UTC)

Preserved in [`results/latest.json`](results/latest.json) against [`urls.json`](urls.json) (15 live URLs + 5 dead controls): Naive Binary HEAD marked **7 / 15 (46.67%)** live URLs broken vs **0 / 15 (0.00%)** for 3-State Triage (2 Amazon Range GET recoveries + 5 WAF quarantines, 5/5 dead recall).

---

## Quick Start

Requires Python 3.9+ (standard library only, no `pip install`):

```bash
# 1. Run deterministic in-memory unit tests (20 tests: 11 v1 + 9 v2, zero network required)
python3 -m unittest discover -s tests -v

# 2. Run the 200-URL Benchmark v2.0 live against public URLs
python3 benchmark_v2.py --urls corpus_v2_200.json \
  --out results/v2_200_summary.json \
  --csv results/v2_200_results.csv \
  --timeout 8 --recheck-delay 0.5 --workers 12

# 3. Run the original v1.1 20-URL stress test
python3 benchmark.py --urls urls.json --out results/latest.json --timeout 8 --recheck-delay 1.0
```

## Methodology & Limits (Read Before Citing)

- **Curated multi-category corpus, not a random web sample**: `corpus_v2_200.json` intentionally includes 60 WAF/bot-walled and HEAD-restricted URLs alongside 90 open/redirect live URLs, 30 dead controls, and 20 deterministic `5xx`/`408` controls. Do not extrapolate `31.33%` or `39.41%` as the average false-positive rate of the open web.
- **Algorithm comparison, not third-party SaaS execution**: Track 1 and Track 2 model documented HTTP probe behaviors using the exact same User-Agent as Track 3. No third-party cloud link-checker SaaS services are executed in `benchmark_v2.py`.
- **Quarantine is not proof of life**: Moving `401`/`403`/`429`/`999` responses into `bot_blocked` (and `5xx`/`408`/timeouts into `temporary_error`) prevents bulk cleanup from deleting live links, but quarantined URLs still require manual or real-browser review.
- **IP, ASN, and soft-404 limits**: Live HTTP outcomes vary by runner IP reputation, ASN, and transient site availability; full run metadata (User-Agent, timeout, retry delay, Python version, OS family) is recorded in each JSON result file.

## Disclosure

Maintained by OneSmallIf Software LLC, the team behind [LinkGauge – WordPress Broken Link Checker](https://linkgauge.onesmallif.com/) ([WordPress.org](https://wordpress.org/plugins/linkgauge/)). All Python and shell benchmark code in this repository is MIT-licensed for independent inspection and reproduction.
