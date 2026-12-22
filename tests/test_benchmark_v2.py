import csv
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import benchmark_v2

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_V2_PATH = REPO_ROOT / "corpus_v2_200.json"

EXPECTED_CATEGORY_COUNTS = {
    "waf_bot_wall_live": 40,
    "head_restricted_live": 20,
    "live_standard": 70,
    "live_redirect": 20,
    "confirmed_dead": 30,
    "temporary_5xx_408": 20,
}

EXPECTED_GROUND_TRUTH_BY_CATEGORY = {
    "waf_bot_wall_live": "live",
    "head_restricted_live": "live",
    "live_standard": "live",
    "live_redirect": "live",
    "confirmed_dead": "dead",
    "temporary_5xx_408": "temporary_error",
}


class CorpusV2IntegrityTests(unittest.TestCase):
    def test_corpus_v2_has_exactly_200_unique_valid_urls_across_6_categories(self):
        data = json.loads(CORPUS_V2_PATH.read_text(encoding="utf-8"))
        urls = data["urls"]
        self.assertEqual(len(urls), 200)

        seen_urls = set()
        seen_ids = set()
        counts = {}

        for entry in urls:
            url = entry["url"]
            item_id = entry["id"]
            category = entry["category"]
            truth = entry["ground_truth"]

            self.assertNotIn(url, seen_urls, f"Duplicate URL found: {url}")
            self.assertNotIn(item_id, seen_ids, f"Duplicate ID found: {item_id}")
            seen_urls.add(url)
            seen_ids.add(item_id)

            self.assertEqual(url, url.strip(), f"URL has leading/trailing space: {url}")
            self.assertNotIn(" ", url, f"URL contains whitespace: {url}")

            parsed = urllib.parse.urlsplit(url)
            self.assertIn(parsed.scheme, ("http", "https"), f"Invalid scheme: {url}")
            self.assertTrue(bool(parsed.hostname), f"Missing hostname: {url}")

            self.assertIn(category, EXPECTED_CATEGORY_COUNTS)
            self.assertEqual(
                truth,
                EXPECTED_GROUND_TRUTH_BY_CATEGORY[category],
                f"Unexpected ground_truth for {item_id}",
            )
            counts[category] = counts.get(category, 0) + 1

        self.assertEqual(len(seen_urls), 200)
        self.assertEqual(counts, EXPECTED_CATEGORY_COUNTS)


class BenchmarkV2ClassifierTests(unittest.TestCase):
    """Deterministic in-memory unit tests for all 3 tracks of benchmark_v2."""

    def test_all_three_tracks_use_identical_user_agent(self):
        seen_uas = []

        def fake_hop(url, method, headers, timeout, rate_limiter=None):
            seen_uas.append((method, headers["User-Agent"]))
            return 200, {}, "", "", ""

        with patch.object(benchmark_v2, "_single_http_hop", side_effect=fake_hop):
            benchmark_v2.run_track1_naive_head("https://example.test/ok")
            benchmark_v2.run_track2_legacy_2state("https://example.test/ok")
            benchmark_v2.run_track3_linkgauge_4state(
                "https://example.test/ok", recheck_delay=0
            )

        self.assertEqual(len(seen_uas), 3)
        for _, ua in seen_uas:
            self.assertEqual(ua, benchmark_v2.DEFAULT_USER_AGENT)

    def test_track3_isolates_500_503_522_408_and_timeout_as_temporary_error(self):
        cases = [
            (500, {}, "", "", "HTTP 500"),
            (502, {}, "", "", "HTTP 502"),
            (503, {}, "", "", "HTTP 503"),
            (504, {}, "", "", "HTTP 504"),
            (522, {}, "", "", "HTTP 522"),
            (408, {}, "", "", "HTTP 408"),
            (None, {}, "", "timeout", "TimeoutError: timed out"),
            (None, {}, "", "tls_error", "SSLError: cert verify failed"),
            (None, {}, "", "transient_dns", "gaierror: temporary failure"),
        ]
        for ret in cases:
            with patch.object(benchmark_v2, "_single_http_hop", return_value=ret):
                t1 = benchmark_v2.run_track1_naive_head("https://example.test/temp")
                t2 = benchmark_v2.run_track2_legacy_2state("https://example.test/temp")
                t3 = benchmark_v2.run_track3_linkgauge_4state(
                    "https://example.test/temp", recheck_delay=0
                )
            self.assertEqual(t1["status"], "broken", f"Track 1 failed for {ret}")
            self.assertEqual(t2["status"], "broken", f"Track 2 failed for {ret}")
            self.assertEqual(
                t3["bucket"], "temporary_error", f"Track 3 failed for {ret}"
            )
            self.assertNotEqual(t3["bucket"], "verified_broken")
            self.assertEqual(t3["checks"], 1)

    def test_track3_isolates_403_429_999_and_waf_challenges_as_bot_blocked(self):
        cases = [
            (401, {}, "", "", "HTTP 401"),
            (403, {}, "", "", "HTTP 403"),
            (407, {}, "", "", "HTTP 407"),
            (409, {}, "", "", "HTTP 409"),
            (429, {}, "", "", "HTTP 429"),
            (451, {}, "", "", "HTTP 451"),
            (999, {}, "", "", "HTTP 999"),
            (403, {"cf-mitigated": "challenge"}, "", "", "HTTP 403"),
            (503, {"cf-mitigated": "challenge"}, "", "", "HTTP 503"),
            (202, {"x-amzn-waf-action": "challenge"}, "", "", ""),
            (
                403,
                {"x-datadome": "protected"},
                "<html>geo.captcha-delivery.com</html>",
                "",
                "HTTP 403",
            ),
        ]
        for ret in cases:
            with patch.object(benchmark_v2, "_single_http_hop", return_value=ret):
                t3 = benchmark_v2.run_track3_linkgauge_4state(
                    "https://example.test/waf", recheck_delay=0
                )
            self.assertEqual(t3["bucket"], "bot_blocked", f"Track 3 failed for {ret}")
            self.assertNotEqual(t3["bucket"], "verified_broken")

        # Also verify Track 1 and Track 2 mark 403/429/999 as broken (no WAF quarantine)
        for code in (403, 429, 999):
            with patch.object(
                benchmark_v2,
                "_single_http_hop",
                return_value=(code, {}, "", "", f"HTTP {code}"),
            ):
                t1 = benchmark_v2.run_track1_naive_head("https://example.test/waf")
                t2 = benchmark_v2.run_track2_legacy_2state("https://example.test/waf")
            self.assertEqual(t1["status"], "broken")
            self.assertEqual(t2["status"], "broken")

    def test_track3_recovers_amazon_head_405_via_range_get_200_as_healthy(self):
        seen_ranges = []

        def fake_hop(url, method, headers, timeout, rate_limiter=None):
            if method == "HEAD":
                return 405, {}, "", "", "HTTP 405"
            if method == "GET":
                seen_ranges.append(headers.get("Range"))
                if headers.get("Range") == "bytes=0-8191":
                    return 200, {}, "<html>Amazon product</html>", "", ""
                return 200, {}, "<html>Amazon full GET</html>", "", ""
            return 500, {}, "", "", "unexpected"

        with patch.object(benchmark_v2, "_single_http_hop", side_effect=fake_hop):
            t1 = benchmark_v2.run_track1_naive_head(
                "https://www.amazon.com/dp/B09G9FPHY6"
            )
            t2 = benchmark_v2.run_track2_legacy_2state(
                "https://www.amazon.com/dp/B09G9FPHY6"
            )
            t3 = benchmark_v2.run_track3_linkgauge_4state(
                "https://www.amazon.com/dp/B09G9FPHY6", recheck_delay=0
            )

        self.assertEqual(t1["status"], "broken")
        self.assertEqual(t1["http"], "405")
        self.assertEqual(t2["status"], "healthy")
        self.assertTrue(t2["recovered_via_405_get"])
        self.assertEqual(t3["bucket"], "healthy")
        self.assertEqual(t3["http"], "200")
        self.assertEqual(t3["method"], "HEAD->RANGE_GET")
        self.assertTrue(t3["recovered_via_range_get"])
        self.assertIn("bytes=0-8191", seen_ranges)

    def test_track2_only_falls_back_on_405_while_track3_recovers_head_403_get_200(self):
        def fake_hop(url, method, headers, timeout, rate_limiter=None):
            if method == "HEAD":
                return 403, {}, "", "", "HTTP 403"
            if method == "GET" and headers.get("Range") == "bytes=0-8191":
                return 206, {}, "<html>ok</html>", "", ""
            return 500, {}, "", "", "unexpected"

        with patch.object(benchmark_v2, "_single_http_hop", side_effect=fake_hop):
            t2 = benchmark_v2.run_track2_legacy_2state("https://example.test/head403")
            t3 = benchmark_v2.run_track3_linkgauge_4state(
                "https://example.test/head403", recheck_delay=0
            )

        self.assertEqual(t2["status"], "broken")
        self.assertEqual(len(t2["probes"]), 1)
        self.assertEqual(t3["bucket"], "healthy")
        self.assertTrue(t3["recovered_via_range_get"])

    def test_track3_catches_404_410_and_nxdomain_on_2_strike(self):
        for status, err_kind, expected_method in (
            (404, "", "HEAD->RANGE_GET(x2)"),
            (410, "", "HEAD->RANGE_GET(x2)"),
            (None, "nxdomain", "HEAD(x2)"),
        ):
            with patch.object(
                benchmark_v2,
                "_single_http_hop",
                return_value=(status, {}, "", err_kind, "dead"),
            ):
                t3 = benchmark_v2.run_track3_linkgauge_4state(
                    "https://example.test/dead", recheck_delay=0
                )
            self.assertEqual(t3["bucket"], "verified_broken")
            self.assertEqual(t3["checks"], 2)
            self.assertEqual(t3["method"], expected_method)

    def test_track3_transient_404_recovers_on_second_strike_without_verified_broken(self):
        calls = {"n": 0}

        def fake_hop(url, method, headers, timeout, rate_limiter=None):
            calls["n"] += 1
            if calls["n"] <= 2:
                return 404, {}, "", "", "HTTP 404"
            return 200, {}, "", "", ""

        with patch.object(benchmark_v2, "_single_http_hop", side_effect=fake_hop):
            t3 = benchmark_v2.run_track3_linkgauge_4state(
                "https://example.test/flaky-404", recheck_delay=0
            )

        self.assertEqual(t3["bucket"], "healthy")
        self.assertTrue(t3["transient_recovered"])
        self.assertEqual(t3["checks"], 2)

    def test_summary_and_csv_schema(self):
        rows = [
            {
                "id": "live_1",
                "category": "head_restricted_live",
                "ground_truth": "live",
                "url": "https://www.amazon.com/dp/B09G9FPHY6",
                "track1": {"status": "broken", "http": "405"},
                "track2": {
                    "status": "healthy",
                    "http": "200",
                    "recovered_via_405_get": True,
                },
                "track3": {
                    "bucket": "healthy",
                    "http": "200",
                    "method": "HEAD->RANGE_GET",
                    "recovered_via_range_get": True,
                },
                "elapsed_ms": 120,
            },
            {
                "id": "waf_1",
                "category": "waf_bot_wall_live",
                "ground_truth": "live",
                "url": "https://www.g2.com/",
                "track1": {"status": "broken", "http": "403"},
                "track2": {
                    "status": "broken",
                    "http": "403",
                    "recovered_via_405_get": False,
                },
                "track3": {
                    "bucket": "bot_blocked",
                    "http": "403",
                    "method": "HEAD->RANGE_GET",
                    "recovered_via_range_get": False,
                },
                "elapsed_ms": 210,
            },
            {
                "id": "temp_1",
                "category": "temporary_5xx_408",
                "ground_truth": "temporary_error",
                "url": "https://httpbingo.org/status/503?case=1",
                "track1": {"status": "broken", "http": "503"},
                "track2": {
                    "status": "broken",
                    "http": "503",
                    "recovered_via_405_get": False,
                },
                "track3": {
                    "bucket": "temporary_error",
                    "http": "503",
                    "method": "HEAD",
                    "recovered_via_range_get": False,
                },
                "elapsed_ms": 95,
            },
            {
                "id": "dead_1",
                "category": "confirmed_dead",
                "ground_truth": "dead",
                "url": "https://httpbingo.org/status/404?case=1",
                "track1": {"status": "broken", "http": "404"},
                "track2": {
                    "status": "broken",
                    "http": "404",
                    "recovered_via_405_get": False,
                },
                "track3": {
                    "bucket": "verified_broken",
                    "http": "404",
                    "method": "HEAD->RANGE_GET(x2)",
                    "recovered_via_range_get": False,
                },
                "elapsed_ms": 400,
            },
        ]

        summary = benchmark_v2.summarize_results(rows)
        self.assertEqual(summary["total_urls"], 4)
        self.assertEqual(summary["track1_naive_head"]["live_false_positive_rate_pct"], 100.0)
        self.assertEqual(summary["track2_legacy_2state_model"]["live_false_positive_rate_pct"], 50.0)
        self.assertEqual(summary["track3_linkgauge_v140_4state"]["live_false_positive_rate_pct"], 0.0)
        self.assertEqual(
            summary["track3_linkgauge_v140_4state"]["temporary_error_isolation_accuracy_pct"],
            100.0,
        )
        self.assertEqual(
            summary["track3_linkgauge_v140_4state"]["temporary_error_false_broken"], 0
        )
        self.assertEqual(
            summary["track3_linkgauge_v140_4state"]["durable_dead_recall_pct"], 100.0
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "out.csv"
            benchmark_v2.write_results_csv(rows, csv_path)
            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                self.assertEqual(reader.fieldnames, benchmark_v2.CSV_COLUMNS)
                parsed_rows = list(reader)
            self.assertEqual(len(parsed_rows), 4)
            self.assertEqual(parsed_rows[0]["track3_bucket"], "healthy")
            self.assertEqual(parsed_rows[1]["track3_bucket"], "bot_blocked")
            self.assertEqual(parsed_rows[2]["track3_bucket"], "temporary_error")
            self.assertEqual(parsed_rows[3]["track3_bucket"], "verified_broken")


if __name__ == "__main__":
    unittest.main()
