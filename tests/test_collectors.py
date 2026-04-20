import datetime as dt
import unittest

from checker.collectors import collect_proxy_envs, compare_timezones, describe_dns_server


class CollectorTests(unittest.TestCase):
    def test_describe_dns_server_marks_localhost_stub(self):
        self.assertEqual(describe_dns_server("127.0.0.1"), "127.0.0.1  localhost / 本地 stub")

    def test_collect_proxy_envs_deduplicates_case_variants(self):
        result = collect_proxy_envs(
            {
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "http_proxy": "http://127.0.0.1:7890",
                "HTTPS_PROXY": "http://127.0.0.1:7890",
            }
        )

        self.assertEqual(result.status, "ok")
        self.assertEqual(
            result.value,
            {
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "HTTPS_PROXY": "http://127.0.0.1:7890",
            },
        )

    def test_compare_timezones_prefers_exact_iana_name_match(self):
        result = compare_timezones(
            cli_tz_name="America/Los_Angeles",
            cli_offset=dt.timedelta(hours=-7),
            cli_is_iana=True,
            public_tz_name="America/Los_Angeles",
            public_offset=dt.timedelta(hours=-7),
        )

        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value, "match")

    def test_compare_timezones_flags_offset_mismatch_when_name_is_not_iana(self):
        result = compare_timezones(
            cli_tz_name="Pacific Daylight Time",
            cli_offset=dt.timedelta(hours=-7),
            cli_is_iana=False,
            public_tz_name="America/New_York",
            public_offset=dt.timedelta(hours=-4),
        )

        self.assertEqual(result.status, "error")
        self.assertEqual(result.value, "offset_mismatch")
