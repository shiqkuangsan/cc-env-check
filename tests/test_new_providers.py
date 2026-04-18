import socket
import unittest
from unittest.mock import patch

from cc_env_check.providers import (
    URLJSONClient,
    fetch_dual_stack,
    fetch_proxy_effective,
    fetch_public_ip_family,
)


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


class StubSession:
    def __init__(self, payload=None, exc=None):
        self._payload = payload
        self._exc = exc
        self.calls = []

    def get_json(self, url, timeout=0):
        self.calls.append(url)
        if self._exc is not None:
            raise self._exc
        return self._payload


class FetchPublicIPFamilyTests(unittest.TestCase):
    def test_success_returns_ipapi_shape(self):
        session = StubSession(
            {
                "ip": "1.2.3.4",
                "country_name": "United States",
                "region": "California",
                "city": "SF",
                "org": "ExampleISP",
                "timezone": "America/Los_Angeles",
            }
        )
        result = fetch_public_ip_family(socket.AF_INET, session=session)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["country"], "United States")

    def test_failure_returns_warning(self):
        session = StubSession(exc=RuntimeError("boom"))
        result = fetch_public_ip_family(socket.AF_INET, session=session)
        self.assertEqual(result.status, "warning")


class FetchDualStackTests(unittest.TestCase):
    def test_mismatch_country_returns_error(self):
        v4 = StubSession({"ip": "1.2.3.4", "country_name": "United States", "org": "a"})
        v6 = StubSession({"ip": "2400::1", "country_name": "China", "org": "b"})
        result = fetch_dual_stack(session_v4=v4, session_v6=v6)
        self.assertEqual(result.status, "error")

    def test_same_country_returns_ok(self):
        v4 = StubSession({"ip": "1.2.3.4", "country_name": "United States", "org": "a"})
        v6 = StubSession({"ip": "2400::1", "country_name": "United States", "org": "b"})
        result = fetch_dual_stack(session_v4=v4, session_v6=v6)
        self.assertEqual(result.status, "ok")

    def test_one_family_missing_returns_warning(self):
        v4 = StubSession({"ip": "1.2.3.4", "country_name": "US", "org": "a"})
        v6 = StubSession(exc=OSError("no ipv6"))
        result = fetch_dual_stack(session_v4=v4, session_v6=v6)
        self.assertEqual(result.status, "warning")


class FetchProxyEffectiveTests(unittest.TestCase):
    def test_different_ips_means_proxy_effective(self):
        session = StubSession({"ip": "5.6.7.8", "country_name": "US", "org": ""})
        result = fetch_proxy_effective("1.2.3.4", session_direct=session)
        self.assertEqual(result.status, "ok")

    def test_same_ip_means_proxy_not_effective(self):
        session = StubSession({"ip": "1.2.3.4", "country_name": "CN", "org": ""})
        result = fetch_proxy_effective("1.2.3.4", session_direct=session)
        self.assertEqual(result.status, "error")


class URLJSONClientTests(unittest.TestCase):
    def test_rejects_http_urls(self):
        client = URLJSONClient()
        with self.assertRaises(ValueError):
            client.get_json("http://example.com/foo")
