#!/usr/bin/env python3
"""Benchmark v2.0: Reproducible 3-track HTTP link-triage benchmark comparing:

- Track 1 (Naive Binary HEAD): Single HEAD request; any non-2xx (after
  following redirects) or error is classified as `broken`.
- Track 2 (Legacy 2-State Local Checker Model): Documented algorithmic model
  (NOT executing any third-party plugin or cloud SaaS). Performs HEAD with GET
  fallback on HTTP 405 only, and treats 401/403/408/429/5xx/999/errors as
  `broken` without WAF quarantine or temporary-error separation.
- Track 3 (LinkGauge v1.4.0 4-State Triage Algorithm): HEAD -> bounded Range
  GET (`Range: bytes=0-8191`) fallback, 2-strike durable dead confirmation
  (`404`/`410`/`NXDOMAIN` only -> `verified_broken`), Bot-Blocked quarantine
  (`401/403/407/409/429/451/999` + explicit WAF challenges -> `bot_blocked`),
  and a dedicated Temporary Error / Timeout bucket (`500..599`, `408`, timeout,
  TLS, transient DNS, connection errors -> `temporary_error`, never promoted to
  `verified_broken`).

All three tracks share the exact same User-Agent to isolate algorithmic triage
differences from User-Agent spoofing. Uses Python standard library only.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime
import http.client
import json
import platform
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BOT_BLOCK_CODES = frozenset({401, 403, 407, 409, 429, 451, 999})
DEAD_CODES = frozenset({404, 410})
FALLBACK_TO_RANGE_GET_CODES = frozenset(
    {400, 401, 403, 404, 405, 407, 409, 410, 429, 451, 501, 999}
)
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS = 10
RANGE_HEADER_VALUE = "bytes=0-8191"
MAX_READ_BYTES = 8192

# All three tracks share the exact same User-Agent.
DEFAULT_USER_AGENT = (
    "WPLinkProbeBenchmark/2.0 (+https://linkgauge.onesmallif.com/)"
)

# Strictly EAI_NONAME only; EAI_NODATA is treated as transient_dns.
NXDOMAIN_ERRNOS = frozenset(
    code for code in (getattr(socket, "EAI_NONAME", None),) if code is not None
)

CSV_COLUMNS = [
    "id",
    "category",
    "ground_truth",
    "url",
    "track1_status",
    "track1_http",
    "track2_status",
    "track2_http",
    "track3_bucket",
    "track3_http",
    "track3_method",
    "elapsed_ms",
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic redirect handling to preserve HTTP methods and detect
    redirect loops and bare 3xx responses without Location headers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HostRateLimiter:
    """Thread-safe per-host polite rate limiter.

    Serializes pacing per hostname while allowing distinct hosts to run in
    parallel across worker threads. Skips RFC-2606 `.invalid` hostnames.
    """

    def __init__(self, min_interval_seconds: float = 0.2) -> None:
        self._min_interval = max(0.0, float(min_interval_seconds))
        self._guard = threading.Lock()
        self._next_allowed: Dict[str, float] = {}

    def wait(self, url: str) -> None:
        if self._min_interval <= 0.0:
            return
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host or host.endswith(".invalid"):
            return
        with self._guard:
            now = time.monotonic()
            ready_at = self._next_allowed.get(host, now)
            wait_for = max(0.0, ready_at - now)
            self._next_allowed[host] = max(now, ready_at) + self._min_interval
        if wait_for > 0.0:
            time.sleep(wait_for)


@dataclass
class HttpProbe:
    method: str
    used_range_header: bool
    status: Optional[int]
    final_url: str
    redirect_count: int
    waf_signal: str
    error_kind: str
    error: str
    elapsed_ms: int


def _classify_exception(exc: BaseException) -> Tuple[str, str]:
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
        return "tls_error", f"SSLError: {str(reason)[:120]}"
    if isinstance(reason, (socket.timeout, TimeoutError)) or isinstance(
        exc, (socket.timeout, TimeoutError)
    ):
        return "timeout", f"TimeoutError: {str(reason)[:120]}"
    if isinstance(reason, socket.gaierror):
        if reason.errno in NXDOMAIN_ERRNOS:
            return "nxdomain", f"gaierror({reason.errno}): {str(reason)[:120]}"
        return "transient_dns", f"gaierror({reason.errno}): {str(reason)[:120]}"
    if isinstance(exc, http.client.InvalidURL) or isinstance(
        reason, http.client.InvalidURL
    ):
        return "invalid_url", f"InvalidURL: {str(reason)[:120]}"
    if isinstance(exc, http.client.HTTPException) or isinstance(
        reason, http.client.HTTPException
    ):
        return (
            "connection_error",
            f"{type(reason).__name__}: {str(reason)[:120]}",
        )
    return "connection_error", f"{type(reason).__name__}: {str(reason)[:120]}"


def detect_waf_challenge(
    status: Optional[int],
    headers: Dict[str, str],
    body_snippet: str = "",
) -> str:
    """Detect explicit WAF / anti-bot challenge headers or interstitial bodies.

    Avoids false positives on ordinary Cloudflare-proxied 200 OK pages (never
    triggers on `server: cloudflare` or `cf-ray` alone).
    """
    if headers.get("cf-mitigated", "").strip():
        return f"header:cf-mitigated={headers['cf-mitigated'].strip()[:40]}"
    amzn_waf = headers.get("x-amzn-waf-action", "").strip().lower()
    if amzn_waf in ("captcha", "challenge", "block"):
        return f"header:x-amzn-waf-action={amzn_waf}"
    if (
        headers.get("x-datadome", "").strip().lower() == "protected"
        or "x-dd-b" in headers
        or "x-dd-type" in headers
    ):
        return "header:datadome"
    if headers.get("x-sucuri-block", "").strip():
        return "header:sucuri"
    if headers.get("x-px-blocked", "").strip():
        return "header:perimeterx"

    body = body_snippet.lower()
    if not body:
        return ""

    if (
        "/cdn-cgi/challenge-platform/" in body
        or "window._cf_chl_opt" in body
        or ("just a moment" in body and ("cf_chl" in body or "cloudflare" in body))
    ):
        return "body:cloudflare_challenge"
    if "geo.captcha-delivery.com" in body or (
        "datadome" in body and "captcha" in body
    ):
        return "body:datadome_challenge"
    if "px-captcha" in body or ("perimeterx" in body and "captcha" in body):
        return "body:perimeterx_challenge"
    if "_incapsula_resource" in body:
        return "body:incapsula_challenge"
    if "awswaf" in body and ("gokuprops" in body or "challenge" in body):
        return "body:aws_waf_challenge"
    if status in (202, 403, 429, 503) and (
        "attention required! | cloudflare" in body
        or "verify you are human" in body
        or "enable javascript and cookies to continue" in body
    ):
        return "body:waf_interstitial"
    return ""


def _single_http_hop(
    url: str,
    method: str,
    headers: Dict[str, str],
    timeout: float,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Tuple[Optional[int], Dict[str, str], str, str, str]:
    """Execute one direct HTTP request without env proxies or auto-redirects.

    Returns (status_or_None, lowercased_headers, body_snippet, error_kind, error_msg).
    """
    if rate_limiter is not None:
        rate_limiter.wait(url)

    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        req = urllib.request.Request(url, headers=headers, method=method)
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            snippet = ""
            if method == "GET":
                raw = resp.read(MAX_READ_BYTES)
                snippet = raw.decode("utf-8", errors="ignore")
            return status, hdrs, snippet, "", ""
    except urllib.error.HTTPError as exc:
        hdrs = (
            {k.lower(): v for k, v in exc.headers.items()}
            if exc.headers is not None
            else {}
        )
        snippet = ""
        if method == "GET":
            try:
                raw = exc.read(MAX_READ_BYTES)
                if raw:
                    snippet = raw.decode("utf-8", errors="ignore")
            except Exception:
                snippet = ""
        try:
            exc.close()
        except Exception:
            pass
        return int(exc.code), hdrs, snippet, "", f"HTTP {exc.code}"
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        ValueError,
        socket.timeout,
        TimeoutError,
        OSError,
    ) as exc:
        err_kind, err_msg = _classify_exception(exc)
        return None, {}, "", err_kind, err_msg


def _do_request(
    url: str,
    method: str,
    user_agent: str,
    extra_headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
    max_redirects: int = MAX_REDIRECTS,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> HttpProbe:
    t0 = time.monotonic()
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra_headers:
        headers.update(extra_headers)
    used_range = any(k.lower() == "range" for k in headers)

    current_url = url
    visited = {current_url}
    redirect_count = 0

    while True:
        status, resp_headers, snippet, err_kind, err_msg = _single_http_hop(
            current_url,
            method=method,
            headers=headers,
            timeout=timeout,
            rate_limiter=rate_limiter,
        )
        waf_signal = detect_waf_challenge(status, resp_headers, snippet)

        if status in REDIRECT_CODES:
            location = resp_headers.get("location", "").strip()
            if not location:
                return HttpProbe(
                    method=method,
                    used_range_header=used_range,
                    status=status,
                    final_url=current_url,
                    redirect_count=redirect_count,
                    waf_signal=waf_signal,
                    error_kind="invalid_redirect",
                    error=f"HTTP {status} missing Location header",
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )
            next_url = urllib.parse.urljoin(current_url, location)
            if next_url in visited or redirect_count >= max_redirects:
                return HttpProbe(
                    method=method,
                    used_range_header=used_range,
                    status=status,
                    final_url=current_url,
                    redirect_count=redirect_count,
                    waf_signal=waf_signal,
                    error_kind="redirect_loop",
                    error=f"Redirect loop or limit exceeded ({redirect_count} hops)",
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )
            visited.add(next_url)
            redirect_count += 1
            current_url = next_url
            continue

        return HttpProbe(
            method=method,
            used_range_header=used_range,
            status=status,
            final_url=current_url,
            redirect_count=redirect_count,
            waf_signal=waf_signal,
            error_kind=err_kind,
            error=err_msg,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )


def _format_http_code(probe: HttpProbe) -> str:
    if probe.status is not None:
        return str(probe.status)
    return probe.error_kind or "error"


# ---------------------------------------------------------------------------
# Track 1: Naive Binary HEAD
# ---------------------------------------------------------------------------


def classify_track1_naive(probe: HttpProbe) -> str:
    """Single HEAD; any non-2xx (after redirects) or error is broken."""
    if probe.error_kind or probe.status is None or not (200 <= probe.status < 300):
        return "broken"
    return "healthy"


def run_track1_naive_head(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 8.0,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Dict[str, Any]:
    probe = _do_request(
        url,
        method="HEAD",
        user_agent=user_agent,
        timeout=timeout,
        rate_limiter=rate_limiter,
    )
    return {
        "status": classify_track1_naive(probe),
        "http": _format_http_code(probe),
        "probe": asdict(probe),
    }


# ---------------------------------------------------------------------------
# Track 2: Legacy 2-State Local Checker Model (algorithmic model only)
# ---------------------------------------------------------------------------


def run_track2_legacy_2state(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 8.0,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Dict[str, Any]:
    """Documented algorithmic model of a legacy 2-state local checker.

    Does NOT execute any third-party cloud SaaS or plugin. Behavior:
    - Sends HEAD.
    - Falls back to GET on HTTP 405 ONLY.
    - Treats 401/403/408/429/5xx/999/errors as `broken` (no WAF quarantine and
      no temporary-error separation).
    """
    probes: List[HttpProbe] = []
    head = _do_request(
        url,
        method="HEAD",
        user_agent=user_agent,
        timeout=timeout,
        rate_limiter=rate_limiter,
    )
    probes.append(head)
    active = head
    recovered_via_405_get = False

    if head.status == 405:
        get_probe = _do_request(
            url,
            method="GET",
            user_agent=user_agent,
            timeout=timeout,
            rate_limiter=rate_limiter,
        )
        probes.append(get_probe)
        active = get_probe
        if (
            not get_probe.error_kind
            and get_probe.status is not None
            and 200 <= get_probe.status < 300
        ):
            recovered_via_405_get = True

    if active.error_kind or active.status is None or not (200 <= active.status < 300):
        verdict = "broken"
    else:
        verdict = "healthy"

    return {
        "status": verdict,
        "http": _format_http_code(active),
        "recovered_via_405_get": recovered_via_405_get,
        "probes": [asdict(p) for p in probes],
    }


# ---------------------------------------------------------------------------
# Track 3: LinkGauge v1.4.0 4-State Triage Algorithm
# ---------------------------------------------------------------------------


def _single_triage_pass_v2(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 8.0,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Tuple[str, List[HttpProbe], bool]:
    """Run one pass of LinkGauge v1.4.0 triage (HEAD -> bounded Range GET).

    Returns (pass_verdict, probes, used_range_fallback).
    pass_verdict is one of:
    - "healthy"
    - "bot_blocked"
    - "temporary_error"
    - "candidate_dead" (404, 410, or NXDOMAIN only; requires 2nd check)
    """
    probes: List[HttpProbe] = []
    head = _do_request(
        url,
        method="HEAD",
        user_agent=user_agent,
        timeout=timeout,
        rate_limiter=rate_limiter,
    )
    probes.append(head)

    active = head
    used_range_fallback = False

    should_fallback = (
        head.status in FALLBACK_TO_RANGE_GET_CODES
        or head.error_kind == "connection_error"
        or (head.status == 202 and not head.waf_signal)
    )
    if should_fallback:
        used_range_fallback = True
        rget = _do_request(
            url,
            method="GET",
            user_agent=user_agent,
            extra_headers={"Range": RANGE_HEADER_VALUE},
            timeout=timeout,
            rate_limiter=rate_limiter,
        )
        probes.append(rget)
        active = rget

        # Edge case: 0-byte live documents can reply 416 to a Range request.
        if rget.status == 416:
            plain_get = _do_request(
                url,
                method="GET",
                user_agent=user_agent,
                timeout=timeout,
                rate_limiter=rate_limiter,
            )
            probes.append(plain_get)
            active = plain_get

    # 1. Explicit WAF challenges or bot-block status codes -> Bot-Blocked quarantine
    if active.waf_signal or (active.status in BOT_BLOCK_CODES):
        return "bot_blocked", probes, used_range_fallback

    # 2. Clean 2xx (including 206 Partial Content and 3xx->2xx) -> Healthy
    if not active.error_kind and active.status is not None and 200 <= active.status < 300:
        return "healthy", probes, used_range_fallback

    # 3. Durable dead signals ONLY (404, 410, NXDOMAIN) -> Candidate Dead
    if active.status in DEAD_CODES or active.error_kind == "nxdomain":
        return "candidate_dead", probes, used_range_fallback

    # 4. Everything else (500..599, 408, timeout, TLS, transient DNS,
    #    connection reset, redirect errors) -> Temporary Error (NEVER Verified Broken)
    return "temporary_error", probes, used_range_fallback


def run_track3_linkgauge_4state(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 8.0,
    recheck_delay: float = 0.5,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Dict[str, Any]:
    """LinkGauge v1.4.0 4-State Triage Algorithm.

    Buckets:
    - `healthy`
    - `bot_blocked`
    - `temporary_error`
    - `verified_broken` (2-strike confirmed 404/410/NXDOMAIN only)
    """
    verdict1, probes1, used_range1 = _single_triage_pass_v2(
        url,
        user_agent=user_agent,
        timeout=timeout,
        rate_limiter=rate_limiter,
    )
    if verdict1 != "candidate_dead":
        method_label = "HEAD->RANGE_GET" if used_range1 else "HEAD"
        active = probes1[-1]
        return {
            "bucket": verdict1,
            "http": _format_http_code(active),
            "method": method_label,
            "checks": 1,
            "transient_recovered": False,
            "recovered_via_range_get": (
                verdict1 == "healthy"
                and used_range1
                and any(
                    p.method == "GET"
                    and p.used_range_header
                    and not p.error_kind
                    and p.status is not None
                    and 200 <= p.status < 300
                    for p in probes1[1:]
                )
            ),
            "probes": [asdict(p) for p in probes1],
        }

    if recheck_delay > 0:
        time.sleep(recheck_delay)

    verdict2, probes2, used_range2 = _single_triage_pass_v2(
        url,
        user_agent=user_agent,
        timeout=timeout,
        rate_limiter=rate_limiter,
    )
    all_probes = probes1 + probes2
    used_range = used_range1 or used_range2
    method_label = "HEAD->RANGE_GET(x2)" if used_range else "HEAD(x2)"
    active = probes2[-1]

    if verdict2 == "candidate_dead":
        final_bucket = "verified_broken"
        transient_recovered = False
    elif verdict2 == "healthy":
        final_bucket = "healthy"
        transient_recovered = True
    else:
        final_bucket = verdict2
        transient_recovered = False

    return {
        "bucket": final_bucket,
        "http": _format_http_code(active),
        "method": method_label,
        "checks": 2,
        "transient_recovered": transient_recovered,
        "recovered_via_range_get": False,
        "probes": [asdict(p) for p in all_probes],
    }


def evaluate_url_item(
    item: Dict[str, Any],
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 8.0,
    recheck_delay: float = 0.5,
    rate_limiter: Optional[HostRateLimiter] = None,
) -> Dict[str, Any]:
    url = item["url"]
    t0 = time.monotonic()

    track1 = run_track1_naive_head(
        url, user_agent=user_agent, timeout=timeout, rate_limiter=rate_limiter
    )
    track2 = run_track2_legacy_2state(
        url, user_agent=user_agent, timeout=timeout, rate_limiter=rate_limiter
    )
    track3 = run_track3_linkgauge_4state(
        url,
        user_agent=user_agent,
        timeout=timeout,
        recheck_delay=recheck_delay,
        rate_limiter=rate_limiter,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    return {
        "id": item["id"],
        "category": item["category"],
        "ground_truth": item["ground_truth"],
        "ground_truth_verification": item.get("ground_truth_verification", ""),
        "url": url,
        "track1": track1,
        "track2": track2,
        "track3": track3,
        "elapsed_ms": elapsed_ms,
    }


def _pct(num: int, denom: int) -> float:
    return round((num / denom * 100.0) if denom else 0.0, 2)


def summarize_results(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    live_rows = [r for r in rows if r["ground_truth"] == "live"]
    dead_rows = [r for r in rows if r["ground_truth"] == "dead"]
    temp_rows = [r for r in rows if r["ground_truth"] == "temporary_error"]
    non_dead_rows = live_rows + temp_rows

    # Track 1 aggregates
    t1_live_fp = sum(1 for r in live_rows if r["track1"]["status"] == "broken")
    t1_temp_fb = sum(1 for r in temp_rows if r["track1"]["status"] == "broken")
    t1_dead_tp = sum(1 for r in dead_rows if r["track1"]["status"] == "broken")
    t1_status_counts = {
        "healthy": sum(1 for r in rows if r["track1"]["status"] == "healthy"),
        "broken": sum(1 for r in rows if r["track1"]["status"] == "broken"),
    }

    # Track 2 aggregates
    t2_live_fp = sum(1 for r in live_rows if r["track2"]["status"] == "broken")
    t2_temp_fb = sum(1 for r in temp_rows if r["track2"]["status"] == "broken")
    t2_dead_tp = sum(1 for r in dead_rows if r["track2"]["status"] == "broken")
    t2_405_rec = sum(
        1 for r in live_rows if r["track2"].get("recovered_via_405_get") is True
    )
    t2_status_counts = {
        "healthy": sum(1 for r in rows if r["track2"]["status"] == "healthy"),
        "broken": sum(1 for r in rows if r["track2"]["status"] == "broken"),
    }

    # Track 3 aggregates
    t3_live_fp = sum(
        1 for r in live_rows if r["track3"]["bucket"] == "verified_broken"
    )
    t3_live_healthy = sum(
        1 for r in live_rows if r["track3"]["bucket"] == "healthy"
    )
    t3_live_bot_blocked = sum(
        1 for r in live_rows if r["track3"]["bucket"] == "bot_blocked"
    )
    t3_live_temp_err = sum(
        1 for r in live_rows if r["track3"]["bucket"] == "temporary_error"
    )
    t3_live_range_rec = sum(
        1
        for r in live_rows
        if r["track1"]["status"] == "broken"
        and r["track3"]["bucket"] == "healthy"
        and r["track3"].get("recovered_via_range_get") is True
    )
    t3_temp_isolated = sum(
        1 for r in temp_rows if r["track3"]["bucket"] == "temporary_error"
    )
    t3_temp_fb = sum(
        1 for r in temp_rows if r["track3"]["bucket"] == "verified_broken"
    )
    t3_dead_tp = sum(
        1 for r in dead_rows if r["track3"]["bucket"] == "verified_broken"
    )
    t3_bucket_counts = {
        bucket: sum(1 for r in rows if r["track3"]["bucket"] == bucket)
        for bucket in ("healthy", "bot_blocked", "temporary_error", "verified_broken")
    }

    # Per-category breakdown
    categories: List[str] = []
    for r in rows:
        if r["category"] not in categories:
            categories.append(r["category"])

    by_category: Dict[str, Any] = {}
    category_counts: Dict[str, int] = {}
    for cat in categories:
        c_rows = [r for r in rows if r["category"] == cat]
        category_counts[cat] = len(c_rows)
        by_category[cat] = {
            "count": len(c_rows),
            "ground_truth": c_rows[0]["ground_truth"] if c_rows else "",
            "track1": {
                "healthy": sum(1 for r in c_rows if r["track1"]["status"] == "healthy"),
                "broken": sum(1 for r in c_rows if r["track1"]["status"] == "broken"),
            },
            "track2": {
                "healthy": sum(1 for r in c_rows if r["track2"]["status"] == "healthy"),
                "broken": sum(1 for r in c_rows if r["track2"]["status"] == "broken"),
            },
            "track3": {
                bucket: sum(1 for r in c_rows if r["track3"]["bucket"] == bucket)
                for bucket in (
                    "healthy",
                    "bot_blocked",
                    "temporary_error",
                    "verified_broken",
                )
            },
        }

    return {
        "total_urls": len(rows),
        "ground_truth_counts": {
            "live": len(live_rows),
            "dead": len(dead_rows),
            "temporary_error": len(temp_rows),
        },
        "category_counts": category_counts,
        "track1_naive_head": {
            "live_false_positives": t1_live_fp,
            "live_false_positive_rate_pct": _pct(t1_live_fp, len(live_rows)),
            "temporary_error_false_broken": t1_temp_fb,
            "temporary_error_false_broken_rate_pct": _pct(
                t1_temp_fb, len(temp_rows)
            ),
            "total_false_broken_on_non_dead": t1_live_fp + t1_temp_fb,
            "total_false_broken_rate_pct": _pct(
                t1_live_fp + t1_temp_fb, len(non_dead_rows)
            ),
            "durable_dead_caught": t1_dead_tp,
            "durable_dead_recall_pct": _pct(t1_dead_tp, len(dead_rows)),
            "status_counts": t1_status_counts,
        },
        "track2_legacy_2state_model": {
            "live_false_positives": t2_live_fp,
            "live_false_positive_rate_pct": _pct(t2_live_fp, len(live_rows)),
            "recovered_via_405_get_fallback": t2_405_rec,
            "temporary_error_false_broken": t2_temp_fb,
            "temporary_error_false_broken_rate_pct": _pct(
                t2_temp_fb, len(temp_rows)
            ),
            "total_false_broken_on_non_dead": t2_live_fp + t2_temp_fb,
            "total_false_broken_rate_pct": _pct(
                t2_live_fp + t2_temp_fb, len(non_dead_rows)
            ),
            "durable_dead_caught": t2_dead_tp,
            "durable_dead_recall_pct": _pct(t2_dead_tp, len(dead_rows)),
            "status_counts": t2_status_counts,
        },
        "track3_linkgauge_v140_4state": {
            "live_false_positives": t3_live_fp,
            "live_false_positive_rate_pct": _pct(t3_live_fp, len(live_rows)),
            "live_healthy": t3_live_healthy,
            "live_recovered_via_range_get": t3_live_range_rec,
            "live_quarantined_bot_blocked": t3_live_bot_blocked,
            "live_temporary_errors": t3_live_temp_err,
            "temporary_error_isolated": t3_temp_isolated,
            "temporary_error_isolation_accuracy_pct": _pct(
                t3_temp_isolated, len(temp_rows)
            ),
            "temporary_error_false_broken": t3_temp_fb,
            "total_false_broken_on_non_dead": t3_live_fp + t3_temp_fb,
            "total_false_broken_rate_pct": _pct(
                t3_live_fp + t3_temp_fb, len(non_dead_rows)
            ),
            "durable_dead_caught": t3_dead_tp,
            "durable_dead_recall_pct": _pct(t3_dead_tp, len(dead_rows)),
            "bucket_counts": t3_bucket_counts,
        },
        "by_category": by_category,
    }


def write_results_csv(rows: List[Dict[str, Any]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for r in rows:
            writer.writerow(
                {
                    "id": r["id"],
                    "category": r["category"],
                    "ground_truth": r["ground_truth"],
                    "url": r["url"],
                    "track1_status": r["track1"]["status"],
                    "track1_http": r["track1"]["http"],
                    "track2_status": r["track2"]["status"],
                    "track2_http": r["track2"]["http"],
                    "track3_bucket": r["track3"]["bucket"],
                    "track3_http": r["track3"]["http"],
                    "track3_method": r["track3"]["method"],
                    "elapsed_ms": r["elapsed_ms"],
                }
            )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Benchmark v2.0 (3-track HTTP link-triage benchmark)."
    )
    parser.add_argument(
        "--urls",
        default="corpus_v2_200.json",
        help="Input URL corpus JSON path",
    )
    parser.add_argument(
        "--out",
        default="results/v2_200_summary.json",
        help="Output summary JSON path",
    )
    parser.add_argument(
        "--csv",
        default="results/v2_200_results.csv",
        help="Output per-URL CSV path",
    )
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--recheck-delay", type=float, default=0.5)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--host-delay", type=float, default=0.2)
    args = parser.parse_args()

    corpus_path = Path(args.urls)
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    items: List[Dict[str, Any]] = corpus["urls"]

    rate_limiter = HostRateLimiter(min_interval_seconds=args.host_delay)
    wall_start = time.monotonic()
    ordered_rows: List[Optional[Dict[str, Any]]] = [None] * len(items)
    completed = 0
    print_lock = threading.Lock()

    def _run_indexed(idx: int, item: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        row = evaluate_url_item(
            item,
            user_agent=args.user_agent,
            timeout=args.timeout,
            recheck_delay=args.recheck_delay,
            rate_limiter=rate_limiter,
        )
        return idx, row

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=max(1, args.workers)
    ) as executor:
        futures = [
            executor.submit(_run_indexed, idx, item)
            for idx, item in enumerate(items)
        ]
        for fut in concurrent.futures.as_completed(futures):
            idx, row = fut.result()
            ordered_rows[idx] = row
            with print_lock:
                completed += 1
                print(
                    f"[{completed:3d}/{len(items)}] {row['id']:30s} "
                    f"truth={row['ground_truth']:15s} "
                    f"t1={row['track1']['status']:7s}({row['track1']['http']}) "
                    f"t2={row['track2']['status']:7s}({row['track2']['http']}) "
                    f"t3={row['track3']['bucket']:15s}({row['track3']['http']} {row['track3']['method']})"
                )

    rows = [r for r in ordered_rows if r is not None]
    wall_seconds = round(time.monotonic() - wall_start, 2)
    summary = summarize_results(rows)

    csv_path = Path(args.csv)
    write_results_csv(rows, csv_path)

    payload = {
        "schema_version": "2.0.0",
        "run_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "corpus_name": corpus.get("name", "v2"),
        "corpus_description": corpus.get("description", ""),
        "corpus_path": str(corpus_path),
        "csv_path": str(csv_path),
        "tracks": {
            "track1_naive_head": (
                "Single HEAD request; any non-2xx final status (after redirect "
                "following) or transport/DNS error is marked broken."
            ),
            "track2_legacy_2state_model": (
                "Documented algorithmic model of a legacy 2-state local checker "
                "(NOT executing any third-party cloud SaaS or plugin): HEAD with "
                "GET fallback on HTTP 405 only; classifies 401/403/408/429/5xx/999 "
                "and transport errors as broken without WAF quarantine or "
                "temporary-error separation."
            ),
            "track3_linkgauge_v140_4state": (
                "LinkGauge v1.4.0 4-State Triage Algorithm: HEAD -> bounded "
                "Range GET (bytes=0-8191) fallback, 2-strike durable dead "
                "confirmation (404/410/NXDOMAIN only -> verified_broken), "
                "Bot-Blocked quarantine (401/403/407/409/429/451/999 + explicit "
                "WAF challenges -> bot_blocked), and dedicated Temporary Error / "
                "Timeout isolation (500..599, 408, timeout, TLS, transient DNS "
                "-> temporary_error, never promoted to verified_broken)."
            ),
        },
        "config": {
            "user_agent": args.user_agent,
            "identical_ua_for_all_tracks": True,
            "timeout_seconds": args.timeout,
            "recheck_delay_seconds": args.recheck_delay,
            "workers": args.workers,
            "host_delay_seconds": args.host_delay,
            "range_header": RANGE_HEADER_VALUE,
            "max_read_bytes": MAX_READ_BYTES,
            "max_redirects": MAX_REDIRECTS,
            "total_wall_time_seconds": wall_seconds,
            "python_version": sys.version.split()[0],
            "os_family": platform.system(),
        },
        "summary": summary,
        "results": rows,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== SUMMARY (wall time: {wall_seconds}s) ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
