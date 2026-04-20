from __future__ import annotations

import ipaddress
import io
import json
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from checker import providers, spamhaus


class _StubResponse:
    def __init__(self, body: str, charset: str = "utf-8"):
        self._body = body.encode(charset)
        self._charset = charset

    class _Headers:
        def __init__(self, charset):
            self._charset = charset

        def get_content_charset(self):
            return self._charset

    def __enter__(self):
        self.headers = self._Headers(self._charset)
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body


class _StubTextSession:
    def __init__(self, payload):
        self._payload = payload

    def get_text(self, url, timeout=6, accept="*/*"):  # noqa: ARG002
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class CloudflareTraceTests(unittest.TestCase):
    def test_success_parses_key_value_lines(self):
        payload = "fl=42\nip=1.2.3.4\nloc=US\ncolo=SJC\nwarp=off\ngateway=off\n"

        result = providers.fetch_cloudflare_trace(session=_StubTextSession(payload))
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["ip"], "1.2.3.4")
        self.assertEqual(result.value["loc"], "US")
        self.assertEqual(result.value["colo"], "SJC")

    def test_empty_payload_returns_warning(self):
        result = providers.fetch_cloudflare_trace(session=_StubTextSession("\n"))
        self.assertEqual(result.status, "warning")

    def test_network_failure_returns_warning(self):
        result = providers.fetch_cloudflare_trace(session=_StubTextSession(OSError("boom")))
        self.assertEqual(result.status, "warning")
        self.assertIn("boom", result.error or "")


class _StubSession:
    def __init__(self, payload):
        self._payload = payload

    def get_json(self, url, timeout=6):  # noqa: ARG002
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class ASNTypeTests(unittest.TestCase):
    def test_hosting_is_warning(self):
        session = _StubSession(
            {
                "connection": {
                    "type": "hosting",
                    "isp": "DigitalOcean",
                    "org": "DigitalOcean",
                    "domain": "digitalocean.com",
                },
                "country_code": "US",
            }
        )
        result = providers.fetch_asn_type("1.2.3.4", session=session)
        self.assertEqual(result.status, "warning")
        self.assertEqual(result.value["type"], "hosting")

    def test_isp_is_ok(self):
        session = _StubSession(
            {"connection": {"type": "isp", "isp": "AT&T"}, "country_code": "US"}
        )
        result = providers.fetch_asn_type("1.2.3.4", session=session)
        self.assertEqual(result.status, "ok")

    def test_failure_returns_warning(self):
        session = _StubSession(RuntimeError("boom"))
        result = providers.fetch_asn_type("1.2.3.4", session=session)
        self.assertEqual(result.status, "warning")

    def test_missing_ip_returns_warning(self):
        result = providers.fetch_asn_type("")
        self.assertEqual(result.status, "warning")


class SpecialRangeTests(unittest.TestCase):
    def test_benchmarking_range_returns_error(self):
        result = providers.classify_special_range("198.18.0.1")
        self.assertEqual(result.status, "error")
        self.assertEqual(result.value["kind"], "benchmarking")
        self.assertTrue(result.value["is_special"])

    def test_limited_broadcast_returns_error(self):
        result = providers.classify_special_range("255.255.255.255")
        self.assertEqual(result.status, "error")
        self.assertEqual(result.value["kind"], "limited-broadcast")

    def test_public_ip_returns_ok(self):
        result = providers.classify_special_range("8.8.8.8")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["kind"], "public")
        self.assertFalse(result.value["is_special"])


class NetworkInfoTests(unittest.TestCase):
    def test_success_parses_prefix_and_asns(self):
        session = _StubSession({"data": {"prefix": "8.8.8.0/24", "asns": ["15169"]}})
        with TemporaryDirectory() as tmp:
            result = providers.fetch_network_info(
                "8.8.8.8",
                session=session,
                cache_path=Path(tmp) / "network-info.json",
            )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["prefix"], "8.8.8.0/24")
        self.assertEqual(result.value["asns"], ["15169"])

    def test_missing_prefix_returns_warning(self):
        session = _StubSession({"data": {"asns": ["15169"]}})
        with TemporaryDirectory() as tmp:
            result = providers.fetch_network_info(
                "8.8.8.8",
                session=session,
                cache_path=Path(tmp) / "network-info.json",
            )
        self.assertEqual(result.status, "warning")

    def test_uses_fresh_cache_without_network(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "network-info.json"
            path.write_text(
                json.dumps({"data": {"prefix": "8.8.8.0/24", "asns": ["15169"]}}),
                encoding="utf-8",
            )
            session = _StubSession(RuntimeError("network should not be called"))
            result = providers.fetch_network_info(
                "8.8.8.8",
                session=session,
                cache_path=path,
                ttl=3600,
            )
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.value["prefix"], "8.8.8.0/24")

    def test_falls_back_to_stale_cache_on_network_error(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "network-info.json"
            path.write_text(
                json.dumps({"data": {"prefix": "8.8.8.0/24", "asns": ["15169"]}}),
                encoding="utf-8",
            )
            old = time.time() - 7200
            import os as _os
            _os.utime(path, (old, old))
            session = _StubSession(RuntimeError("timeout"))
            result = providers.fetch_network_info(
                "8.8.8.8",
                session=session,
                cache_path=path,
                ttl=60,
                max_stale=86400,
            )
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.value["prefix"], "8.8.8.0/24")
            self.assertTrue(result.details.get("cache_fallback"))


class RIRTests(unittest.TestCase):
    def test_success_parses_rirs(self):
        session = _StubSession(
            {
                "data": {
                    "resource": "8.8.8.8/32",
                    "rirs": [{"rir": "ARIN"}],
                }
            }
        )
        result = providers.fetch_rir("8.8.8.8", session=session)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["rirs"], ["ARIN"])


class RoutingStatusTests(unittest.TestCase):
    def test_success_parses_visibility_and_origins(self):
        session = _StubSession(
            {
                "data": {
                    "resource": "8.8.8.0/24",
                    "origins": [{"origin": 15169}],
                    "visibility": {
                        "v4": {"ris_peers_seeing": 332, "total_ris_peers": 332},
                        "v6": {"ris_peers_seeing": 0, "total_ris_peers": 0},
                    },
                    "first_seen": {"time": "2002-11-06T16:00:00"},
                    "last_seen": {"time": "2026-04-19T08:00:00"},
                }
            }
        )
        result = providers.fetch_routing_status("8.8.8.0/24", session=session)
        self.assertEqual(result.status, "ok")
        self.assertTrue(result.value["announced"])
        self.assertEqual(result.value["origins"], ["15169"])
        self.assertEqual(result.value["visibility"]["v4_seen"], 332)


class RPKITests(unittest.TestCase):
    def test_success_parses_valid_status(self):
        session = _StubSession(
            {
                "data": {
                    "status": "valid",
                    "validator": "routinator",
                    "validating_roas": [
                        {
                            "origin": "15169",
                            "prefix": "8.8.8.0/24",
                            "validity": "valid",
                            "max_length": 24,
                        }
                    ],
                }
            }
        )
        result = providers.fetch_rpki_status("15169", "8.8.8.0/24", session=session)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["status"], "valid")

    def test_missing_input_returns_warning(self):
        result = providers.fetch_rpki_status("", "")
        self.assertEqual(result.status, "warning")


SAMPLE_DROP = """; Spamhaus DROP List header
1.2.3.0/24 ; SBL123
5.0.0.0/8  ; SBL456
"""


class SpamhausTests(unittest.TestCase):
    def test_parse_lines_skips_comments(self):
        entries = spamhaus._parse_lines(SAMPLE_DROP)
        self.assertEqual(len(entries), 2)
        self.assertEqual(str(entries[0][0]), "1.2.3.0/24")

    def test_match_ip_hits(self):
        entries = spamhaus._parse_lines(SAMPLE_DROP)
        self.assertEqual(spamhaus.match_ip("1.2.3.100", entries)[0], "1.2.3.0/24 ; SBL123")

    def test_match_ip_miss(self):
        entries = spamhaus._parse_lines(SAMPLE_DROP)
        self.assertEqual(spamhaus.match_ip("8.8.8.8", entries), [])

    def test_load_cached_uses_cache_when_fresh(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "drop.txt"
            path.write_text(SAMPLE_DROP, encoding="utf-8")
            called = {"n": 0}

            def downloader():
                called["n"] += 1
                return SAMPLE_DROP

            entries = spamhaus.load_cached_cidrs(
                cache_path=path, ttl=3600, downloader=downloader
            )
            self.assertTrue(entries)
            self.assertEqual(called["n"], 0)

    def test_load_cached_downloads_when_expired(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "drop.txt"
            path.write_text("stale\n", encoding="utf-8")
            old = time.time() - 10 * 86400
            import os as _os
            _os.utime(path, (old, old))
            called = {"n": 0}

            def downloader():
                called["n"] += 1
                return SAMPLE_DROP

            entries = spamhaus.load_cached_cidrs(
                cache_path=path, ttl=3600, downloader=downloader
            )
            self.assertEqual(called["n"], 1)
            self.assertEqual(len(entries), 2)


class SpamhausProviderTests(unittest.TestCase):
    def test_hit_returns_error(self):
        def loader():
            return [(ipaddress.ip_network("1.2.3.0/24"), "1.2.3.0/24 ; SBL")]

        result = providers.fetch_spamhaus_drop("1.2.3.4", loader=loader)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.value["hits"][0], "1.2.3.0/24 ; SBL")

    def test_miss_returns_ok(self):
        def loader():
            return [(ipaddress.ip_network("1.2.3.0/24"), "1.2.3.0/24 ; SBL")]

        result = providers.fetch_spamhaus_drop("8.8.8.8", loader=loader)
        self.assertEqual(result.status, "ok")

    def test_loader_failure_returns_warning(self):
        def loader():
            raise RuntimeError("no network")

        result = providers.fetch_spamhaus_drop("1.2.3.4", loader=loader)
        self.assertEqual(result.status, "warning")

    def test_missing_ip_returns_warning(self):
        result = providers.fetch_spamhaus_drop("")
        self.assertEqual(result.status, "warning")


if __name__ == "__main__":
    unittest.main()
