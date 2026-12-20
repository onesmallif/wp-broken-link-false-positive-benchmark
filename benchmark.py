#!/usr/bin/env python3
"""Reproducible dual-track benchmark comparing a naive binary HEAD baseline
against 3-state HTTP triage (HEAD -> Range GET fallback, 2-strike durable dead
confirmation, and WAF/bot-block quarantine) using the exact same User-Agent.

Uses Python standard library only (zero external dependencies).
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import platform
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BOT_BLOCK_CODES = frozenset({401, 403, 409, 429, 999})
FALLBACK_TO_RANGE_GET_CODES = frozenset({401, 403, 404, 405, 409, 429, 501, 999})
DEAD_CODES = frozenset({404, 410})
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS = 10

# Both Track 1 and Track 2 share the exact same User-Agent to isolate the probe
# algorithm from User-Agent spoofing effects.
DEFAULT_USER_AGENT = (
    "WPLinkProbeBenchmark/1.0 (+https://linkgauge.onesmallif.com/)"
)

# Strictly EAI_NONAME only (EAI_NODATA indicates no address record / resolver
# ambiguity and is treated as transient_dns rather than confirmed NXDOMAIN).
NXDOMAIN_ERRNOS = frozenset(
    code for code in (getattr(socket, "EAI_NONAME", None),) if code is not None
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib's automatic redirect handling so we can preserve HTTP
    methods accurately, detect redirect loops, and reject bare 3xx responses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class HttpProbe:
    method: str
    used_range_header: bool
    status: Optional[int]
    final_url: str
    redirect_count: int
    cf_mitigated: str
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


def _single_http_hop(
    url: str,
    method: str,
    headers: Dict[str, str],
    timeout: float,
) -> Tuple[Optional[int], Dict[str, str], str, str]:
    """Execute one direct HTTP request without proxies or redirect chasing.

    Disabling environment proxies via ProxyHandler({}) guarantees resolver
    errors originate from the target host rather than an unresolvable proxy.
    Returns (status_code_or_None, lowercased_headers, error_kind, error_msg).
    """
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
            if method == "GET":
                resp.read(2048)
            return status, hdrs, "", ""
    except urllib.error.HTTPError as exc:
        hdrs = (
            {k.lower(): v for k, v in exc.headers.items()}
            if exc.headers is not None
            else {}
        )
        return int(exc.code), hdrs, "", f"HTTP {exc.code}"
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        ValueError,
        socket.timeout,
        TimeoutError,
        OSError,
    ) as exc:
        err_kind, err_msg = _classify_exception(exc)
        return None, {}, err_kind, err_msg


def _do_request(
    url: str,
    method: str,
    user_agent: str,
    extra_headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    max_redirects: int = MAX_REDIRECTS,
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
        status, resp_headers, err_kind, err_msg = _single_http_hop(
            current_url, method=method, headers=headers, timeout=timeout
        )
        cf_mit = resp_headers.get("cf-mitigated", "")

        if status in REDIRECT_CODES:
            location = resp_headers.get("location", "").strip()
            if not location:
                return HttpProbe(
                    method=method,
                    used_range_header=used_range,
                    status=status,
                    final_url=current_url,
                    redirect_count=redirect_count,
                    cf_mitigated=cf_mit,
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
                    cf_mitigated=cf_mit,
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
            cf_mitigated=cf_mit,
            error_kind=err_kind,
            error=err_msg,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )


def classify_naive_head(probe: HttpProbe) -> str:
    """Binary baseline: treats any non-2xx status or error as broken."""
    if probe.error_kind or probe.status is None or not (200 <= probe.status < 300):
        return "broken"
    return "working"


def run_naive_track(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    probe = _do_request(
        url, method="HEAD", user_agent=user_agent, timeout=timeout
    )
    return {
        "verdict": classify_naive_head(probe),
        "probe": asdict(probe),
    }


def _single_triage_pass(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 10.0,
) -> Tuple[str, List[HttpProbe]]:
    probes: List[HttpProbe] = []
    head = _do_request(
        url, method="HEAD", user_agent=user_agent, timeout=timeout
    )
    probes.append(head)

    active = head
    should_fallback = (
        head.status in FALLBACK_TO_RANGE_GET_CODES
        or head.error_kind in ("connection_error", "timeout")
    )
    if should_fallback:
        rget = _do_request(
            url,
            method="GET",
            user_agent=user_agent,
            extra_headers={"Range": "bytes=0-2047"},
            timeout=timeout,
        )
        probes.append(rget)
        active = rget

    if active.error_kind in ("redirect_loop", "invalid_redirect", "invalid_url"):
        return "redirect_error", probes
    if active.cf_mitigated or (active.status in BOT_BLOCK_CODES):
        return "bot_blocked", probes
    if active.status is not None and 200 <= active.status < 300:
        if active.redirect_count > 0:
            return "working_redirect", probes
        return "working", probes
    if active.status in DEAD_CODES or active.error_kind == "nxdomain":
        return "candidate_dead", probes
    if active.error_kind in ("timeout", "tls_error", "transient_dns", "connection_error"):
        return "transport_error", probes
    return "server_error", probes


def run_three_state_track(
    url: str,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = 10.0,
    recheck_delay: float = 1.5,
) -> Dict[str, Any]:
    """3-state triage:
    - working / working_redirect (2xx only)
    - bot_blocked (quarantined 401/403/409/429/999 or cf-mitigated challenge)
    - confirmed_dead (durable 404/410/NXDOMAIN confirmed across two checks)
    - transient_recovered / transport_error / redirect_error / server_error
    """
    verdict1, probes1 = _single_triage_pass(
        url, user_agent=user_agent, timeout=timeout
    )
    if verdict1 != "candidate_dead":
        return {
            "verdict": verdict1,
            "checks": 1,
            "probes": [asdict(p) for p in probes1],
        }

    if recheck_delay > 0:
        time.sleep(recheck_delay)

    verdict2, probes2 = _single_triage_pass(
        url, user_agent=user_agent, timeout=timeout
    )
    all_probes = [asdict(p) for p in (probes1 + probes2)]
    if verdict2 == "candidate_dead":
        return {"verdict": "confirmed_dead", "checks": 2, "probes": all_probes}
    if verdict2 in ("working", "working_redirect"):
        return {
            "verdict": "transient_recovered",
            "checks": 2,
            "probes": all_probes,
        }
    return {"verdict": verdict2, "checks": 2, "probes": all_probes}


def _recovered_via_range_get(row: Dict[str, Any]) -> bool:
    if row["naive_head"]["verdict"] != "broken":
        return False
    triage = row["three_state"]
    if triage["verdict"] not in ("working", "working_redirect"):
        return False
    probes = triage.get("probes", [])
    if len(probes) < 2:
        return False
    return any(
        p.get("method") == "GET"
        and p.get("used_range_header") is True
        and p.get("status") is not None
        and 200 <= int(p["status"]) < 300
        for p in probes[1:]
    )


def summarize_results(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    live_rows = [r for r in rows if r["ground_truth"] == "live"]
    dead_rows = [r for r in rows if r["ground_truth"] == "dead"]

    naive_fp = sum(1 for r in live_rows if r["naive_head"]["verdict"] == "broken")
    triage_fp = sum(
        1 for r in live_rows if r["three_state"]["verdict"] == "confirmed_dead"
    )
    triage_quarantined = sum(
        1 for r in live_rows if r["three_state"]["verdict"] == "bot_blocked"
    )
    triage_recovered_via_range = sum(
        1 for r in live_rows if _recovered_via_range_get(r)
    )
    triage_transport_errors = sum(
        1 for r in live_rows if r["three_state"]["verdict"] == "transport_error"
    )

    naive_tp = sum(1 for r in dead_rows if r["naive_head"]["verdict"] == "broken")
    triage_tp = sum(
        1 for r in dead_rows if r["three_state"]["verdict"] == "confirmed_dead"
    )

    return {
        "total_urls": len(rows),
        "live_urls": len(live_rows),
        "dead_urls": len(dead_rows),
        "naive_head_false_positives": naive_fp,
        "naive_head_false_positive_rate_pct": round(
            (naive_fp / len(live_rows) * 100.0) if live_rows else 0.0, 2
        ),
        "three_state_false_positives": triage_fp,
        "three_state_false_positive_rate_pct": round(
            (triage_fp / len(live_rows) * 100.0) if live_rows else 0.0, 2
        ),
        "three_state_quarantined_bot_blocks": triage_quarantined,
        "three_state_recovered_via_range_get": triage_recovered_via_range,
        "three_state_live_transport_errors": triage_transport_errors,
        "naive_head_dead_recall_pct": round(
            (naive_tp / len(dead_rows) * 100.0) if dead_rows else 0.0, 2
        ),
        "three_state_dead_recall_pct": round(
            (triage_tp / len(dead_rows) * 100.0) if dead_rows else 0.0, 2
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run dual-track broken-link false-positive benchmark."
    )
    parser.add_argument("--urls", default="urls.json", help="Input URL corpus JSON")
    parser.add_argument(
        "--out", default="results/latest.json", help="Output JSON path"
    )
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--recheck-delay", type=float, default=1.5)
    args = parser.parse_args()

    corpus = json.loads(Path(args.urls).read_text(encoding="utf-8"))
    rows: List[Dict[str, Any]] = []

    for item in corpus["urls"]:
        url = item["url"]
        naive = run_naive_track(
            url, user_agent=args.user_agent, timeout=args.timeout
        )
        triage = run_three_state_track(
            url,
            user_agent=args.user_agent,
            timeout=args.timeout,
            recheck_delay=args.recheck_delay,
        )
        rows.append(
            {
                "id": item["id"],
                "category": item["category"],
                "ground_truth": item["ground_truth"],
                "ground_truth_verification": item.get(
                    "ground_truth_verification", ""
                ),
                "url": url,
                "naive_head": naive,
                "three_state": triage,
            }
        )
        print(
            f"[{item['id']}] truth={item['ground_truth']:4s} "
            f"naive={naive['verdict']:7s}({naive['probe']['status']}) "
            f"triage={triage['verdict']:16s}({triage['probes'][-1]['status']}) "
            f"{url}"
        )

    summary = summarize_results(rows)
    payload = {
        "schema_version": "1.1.0",
        "run_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "corpus_name": corpus.get("name", "default"),
        "config": {
            "user_agent": args.user_agent,
            "identical_ua_for_both_tracks": True,
            "timeout_seconds": args.timeout,
            "recheck_delay_seconds": args.recheck_delay,
            "max_redirects": MAX_REDIRECTS,
            "python_version": sys.version.split()[0],
            "os_family": platform.system(),
        },
        "summary": summary,
        "results": rows,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
