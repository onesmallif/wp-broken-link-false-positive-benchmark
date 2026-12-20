# HTTP Broken-Link False-Positive Stress Benchmark

A standalone, zero-dependency Python benchmark that compares two link-checking algorithms using the **exact same User-Agent** on a curated 20-URL stress test:

1. **Track 1 (Naive Binary HEAD Baseline)**: Sends a single `HEAD` request and classifies any non-2xx status or error as broken.
2. **Track 2 (3-State HTTP Triage)**: Runs `HEAD`, automatically falls back to `GET` with `Range: bytes=0-2047` on `401`, `403`, `404`, `405`, `409`, `429`, `501`, `999`, timeouts, or connection resets, isolates `401/403/409/429/999` and Cloudflare `cf-mitigated` challenges as bot-blocked for manual review, separates transient transport failures from durable death, and requires two separate checks before marking `404`, `410`, or NXDOMAIN as confirmed dead.

## Latest Reproducible Run (2026-12-19 UTC)

Recorded in [`results/latest.json`](results/latest.json) against [`urls.json`](urls.json) (a curated 20-URL stress corpus: 15 public live URLs and 5 durable dead controls; both tracks sent `WPLinkProbeBenchmark/1.0`):

**Key takeaway**: Seven false alarms became two successful Range GET recoveries and five manual-review cases on this curated 20-URL stress test.

| Metric | Track 1: Naive Binary HEAD | Track 2: 3-State Triage |
| :--- | ---: | ---: |
| Live URLs falsely marked dead / broken | **7 / 15 (46.67%)** | **0 / 15 (0.00%)** |
| Live URLs recovered to HTTP 200 via Range GET | 0 | **2** (Amazon `HEAD 405 -> Range GET 200`) |
| Live URLs quarantined as bot-blocked (manual review) | 0 | **5** (G2, Reddit, Medium, Indeed, Glassdoor `403`) |
| Live URLs marked as transport errors | 0 | 0 |
| Durable dead controls caught (`404`, `410`, NXDOMAIN) | 5 / 5 (100.0%) | 5 / 5 (100.0%, verified twice) |

## Quick Start

Requires Python 3.9+ (standard library only, no `pip install`):

```bash
# 1. Run deterministic in-memory unit tests (11 tests, no network or socket bind required)
python3 -m unittest discover -s tests -v

# 2. Run the live dual-track stress test against public URLs
python3 benchmark.py --urls urls.json --out results/latest.json --timeout 8 --recheck-delay 1.0
```

## Methodology & Limits (Read Before Citing)

- **Curated stress test, not a random web sample**: `urls.json` intentionally concentrates 10 of 15 live URLs on WAF-protected or HEAD-restricted hosts to stress-test edge behavior. Do not extrapolate `46.67%` as the average false-positive rate of the open web.
- **Algorithm comparison, not a plugin benchmark**: Track 1 models a minimal binary `HEAD` baseline using the same User-Agent as Track 2. No third-party WordPress plugins are executed in this script.
- **Ground-truth verification**: Each live entry in `urls.json` documents how it was verified on `2026-12-19`: desktop-browser checks for WAF-protected and bot-walled pages, and direct HTTP `200` / `301 -> 200` checks for open standard pages. HTTP status codes alone cannot prove availability behind a WAF.
- **Direct probes without proxy chaining**: The runner disables environment proxies so resolver failures reflect the target hostname rather than a misconfigured proxy. Only unknown-host DNS failures qualify as NXDOMAIN; ambiguous or temporary resolver errors stay in transport errors.
- **Quarantine is not proof of life**: Moving `403` or `999` responses into a bot-blocked queue prevents bulk cleanup from deleting live links, but a blocked URL can still be removed behind the firewall and still needs manual or real-browser review.
- **IP, ASN, and soft-404 limits**: Results vary by runner IP reputation and ASN, and pure HTTP checks cannot detect soft-404 pages that redirect with `HTTP 200`. Full run settings (User-Agent, timeout, retry delay, Python version, OS family) are saved in `results/latest.json`.

## Disclosure

Maintained by OneSmallIf Software LLC, the team behind [LinkGauge – WordPress Broken Link Checker](https://linkgauge.onesmallif.com/) ([WordPress.org](https://wordpress.org/plugins/linkgauge/)). This repository contains standalone MIT-licensed Python code so anyone can inspect and reproduce the probe behavior independently.
