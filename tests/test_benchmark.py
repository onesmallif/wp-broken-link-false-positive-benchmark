import http.client
import socket
import unittest
from unittest.mock import patch

import benchmark


class BenchmarkClassifierTests(unittest.TestCase):
    """Deterministic in-memory unit tests (no loopback socket required, so tests
    run identically in restricted CI and read-only sandboxes)."""

    def test_identical_default_user_agent_used_by_both_tracks(self):
        seen_uas = []

        def fake_hop(url, method, headers, timeout):
            seen_uas.append((method, headers["User-Agent"]))
            return 200, {}, "", ""

        with patch.object(benchmark, "_single_http_hop", side_effect=fake_hop):
            benchmark.run_naive_track("https://example.test/ok")
            benchmark.run_three_state_track("https://example.test/ok", recheck_delay=0)

        self.assertEqual(len(seen_uas), 2)
        self.assertEqual(seen_uas[0][1], seen_uas[1][1])
        self.assertEqual(seen_uas[0][1], benchmark.DEFAULT_USER_AGENT)

    def test_head_405_recovers_via_range_get(self):
        def fake_hop(url, method, headers, timeout):
            if method == "HEAD":
                return 405, {}, "", "HTTP 405"
            if method == "GET" and headers.get("Range") == "bytes=0-2047":
                return 206, {}, "", ""
            return 500, {}, "", "unexpected"

        with patch.object(benchmark, "_single_http_hop", side_effect=fake_hop):
            naive = benchmark.run_naive_track("https://example.test/head-blocked")
            triage = benchmark.run_three_state_track(
                "https://example.test/head-blocked", recheck_delay=0
            )

        self.assertEqual(naive["verdict"], "broken")
        self.assertEqual(triage["verdict"], "working")
        self.assertEqual(triage["probes"][-1]["status"], 206)
        self.assertTrue(triage["probes"][-1]["used_range_header"])

    def test_head_404_but_range_get_200_recovers_as_working(self):
        def fake_hop(url, method, headers, timeout):
            if method == "HEAD":
                return 404, {}, "", "HTTP 404"
            if method == "GET" and headers.get("Range") == "bytes=0-2047":
                return 200, {}, "", ""
            return 500, {}, "", "unexpected"

        with patch.object(benchmark, "_single_http_hop", side_effect=fake_hop):
            naive = benchmark.run_naive_track("https://example.test/head404")
            triage = benchmark.run_three_state_track(
                "https://example.test/head404", recheck_delay=0
            )

        self.assertEqual(naive["verdict"], "broken")
        self.assertEqual(triage["verdict"], "working")

    def test_waf_403_and_999_quarantined_not_dead(self):
        for code, hdrs in ((403, {"cf-mitigated": "challenge"}), (999, {})):
            with patch.object(
                benchmark,
                "_single_http_hop",
                return_value=(code, hdrs, "", f"HTTP {code}"),
            ):
                naive = benchmark.run_naive_track("https://example.test/waf")
                triage = benchmark.run_three_state_track(
                    "https://example.test/waf", recheck_delay=0
                )
            self.assertEqual(naive["verdict"], "broken")
            self.assertEqual(triage["verdict"], "bot_blocked")
            self.assertEqual(triage["probes"][-1]["status"], code)

    def test_real_404_410_and_nxdomain_confirmed_across_two_checks(self):
        for status, err_kind in (
            (404, ""),
            (410, ""),
            (None, "nxdomain"),
        ):
            with patch.object(
                benchmark,
                "_single_http_hop",
                return_value=(status, {}, err_kind, "dead"),
            ):
                triage = benchmark.run_three_state_track(
                    "https://example.test/dead", recheck_delay=0
                )
            self.assertEqual(triage["verdict"], "confirmed_dead")
            self.assertEqual(triage["checks"], 2)

    def test_transport_failures_never_become_confirmed_dead(self):
        for err_kind in ("timeout", "tls_error", "transient_dns", "connection_error"):
            with patch.object(
                benchmark,
                "_single_http_hop",
                return_value=(None, {}, err_kind, err_kind),
            ):
                triage = benchmark.run_three_state_track(
                    "https://example.test/flaky-net", recheck_delay=0
                )
            self.assertEqual(triage["verdict"], "transport_error")

    def test_transient_404_recovers_on_second_check(self):
        calls = {"n": 0}

        def fake_hop(url, method, headers, timeout):
            calls["n"] += 1
            # Pass 1 executes HEAD (404) + Range GET fallback (404).
            if calls["n"] <= 2:
                return 404, {}, "", "HTTP 404"
            return 200, {}, "", ""

        with patch.object(benchmark, "_single_http_hop", side_effect=fake_hop):
            triage = benchmark.run_three_state_track(
                "https://example.test/transient-404", recheck_delay=0
            )
        self.assertEqual(triage["verdict"], "transient_recovered")
        self.assertEqual(triage["checks"], 2)

    def test_redirect_preserves_head_method_and_detects_loops_and_bare_302(self):
        methods = []

        def fake_redirect(url, method, headers, timeout):
            methods.append((method, url))
            if url == "https://example.test/start":
                return 301, {"location": "/end"}, "", "HTTP 301"
            return 200, {}, "", ""

        with patch.object(benchmark, "_single_http_hop", side_effect=fake_redirect):
            triage = benchmark.run_three_state_track(
                "https://example.test/start", recheck_delay=0
            )
        self.assertEqual(triage["verdict"], "working_redirect")
        self.assertEqual(
            methods,
            [
                ("HEAD", "https://example.test/start"),
                ("HEAD", "https://example.test/end"),
            ],
        )

        # Redirect loop must NEVER be working_redirect
        with patch.object(
            benchmark,
            "_single_http_hop",
            return_value=(301, {"location": "https://example.test/loop"}, "", "HTTP 301"),
        ):
            naive_loop = benchmark.run_naive_track("https://example.test/loop")
            triage_loop = benchmark.run_three_state_track(
                "https://example.test/loop", recheck_delay=0
            )
        self.assertEqual(naive_loop["verdict"], "broken")
        self.assertEqual(triage_loop["verdict"], "redirect_error")

        # Bare 302 with no Location header must NEVER be working
        with patch.object(
            benchmark,
            "_single_http_hop",
            return_value=(302, {}, "", "HTTP 302"),
        ):
            naive_bare = benchmark.run_naive_track("https://example.test/bare")
            triage_bare = benchmark.run_three_state_track(
                "https://example.test/bare", recheck_delay=0
            )
        self.assertEqual(naive_bare["verdict"], "broken")
        self.assertEqual(triage_bare["verdict"], "redirect_error")

    def test_summary_counts_only_actual_range_get_recoveries(self):
        rows = [
            {
                "ground_truth": "live",
                "naive_head": {"verdict": "broken"},
                "three_state": {
                    "verdict": "working",
                    "probes": [
                        {"method": "HEAD", "used_range_header": False, "status": 405},
                        {"method": "GET", "used_range_header": True, "status": 200},
                    ],
                },
            },
            {
                # Working without any GET fallback (e.g., HEAD succeeded directly on retry)
                "ground_truth": "live",
                "naive_head": {"verdict": "broken"},
                "three_state": {
                    "verdict": "working",
                    "probes": [
                        {"method": "HEAD", "used_range_header": False, "status": 200},
                    ],
                },
            },
            {
                "ground_truth": "live",
                "naive_head": {"verdict": "broken"},
                "three_state": {"verdict": "bot_blocked", "probes": []},
            },
            {
                "ground_truth": "dead",
                "naive_head": {"verdict": "broken"},
                "three_state": {"verdict": "confirmed_dead", "probes": []},
            },
        ]
        summary = benchmark.summarize_results(rows)
        self.assertEqual(summary["three_state_recovered_via_range_get"], 1)
        self.assertEqual(summary["three_state_quarantined_bot_blocks"], 1)
        self.assertEqual(summary["three_state_false_positive_rate_pct"], 0.0)
        self.assertEqual(summary["three_state_dead_recall_pct"], 100.0)

    def test_eai_nodata_is_transient_dns_not_nxdomain_and_http_exceptions_caught(self):
        nodata_errno = getattr(socket, "EAI_NODATA", None)
        if nodata_errno is not None:
            kind, _ = benchmark._classify_exception(
                socket.gaierror(nodata_errno, "no address")
            )
            self.assertEqual(kind, "transient_dns")

        noname_errno = getattr(socket, "EAI_NONAME", None)
        if noname_errno is not None:
            kind, _ = benchmark._classify_exception(
                socket.gaierror(noname_errno, "not known")
            )
            self.assertEqual(kind, "nxdomain")

        for exc, expected_kind in (
            (http.client.IncompleteRead(b"ab"), "connection_error"),
            (http.client.BadStatusLine("bad"), "connection_error"),
            (http.client.InvalidURL("URL has space"), "invalid_url"),
        ):
            with patch.object(
                benchmark.urllib.request.OpenerDirector,
                "open",
                side_effect=exc,
            ):
                status, _, err_kind, _ = benchmark._single_http_hop(
                    "https://example.test/malformed",
                    method="HEAD",
                    headers={"User-Agent": benchmark.DEFAULT_USER_AGENT},
                    timeout=5.0,
                )
            self.assertIsNone(status)
            self.assertEqual(err_kind, expected_kind)

    def test_unresolvable_env_proxy_is_bypassed(self):
        captured = {}

        def fake_build_opener(*handlers):
            captured["handlers"] = handlers
            class _DummyOpener:
                def open(self, req, timeout=5.0):
                    raise http.client.BadStatusLine("dummy")
            return _DummyOpener()

        with patch.object(
            benchmark.urllib.request, "build_opener", side_effect=fake_build_opener
        ):
            benchmark._single_http_hop(
                "https://example.test/ok",
                method="HEAD",
                headers={"User-Agent": benchmark.DEFAULT_USER_AGENT},
                timeout=5.0,
            )
        proxy_handlers = [
            h for h in captured["handlers"]
            if isinstance(h, benchmark.urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies, {})


if __name__ == "__main__":
    unittest.main()
