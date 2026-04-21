import unittest

from checker.providers import fetch_public_network_info, _sanitize_public_info


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.requested_urls = []

    def get_json(self, url, timeout=0):
        self.requested_urls.append(url)
        response = self._responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response.json()


class ProviderTests(unittest.TestCase):
    def test_public_network_provider_falls_back_to_secondary_https_source(self):
        session = FakeSession(
            [
                RuntimeError("primary down"),
                FakeResponse(
                    {
                        "success": True,
                        "ip": "203.0.113.10",
                        "country": "United States",
                        "region": "California",
                        "city": "San Francisco",
                        "connection": {"isp": "Example ISP", "org": "Example Org"},
                        "timezone": {"id": "America/Los_Angeles"},
                    }
                ),
            ]
        )

        result = fetch_public_network_info(session=session)

        self.assertEqual(result.status, "ok")
        self.assertEqual(result.source, "ipwho.is")
        self.assertEqual(result.value["ip"], "203.0.113.10")
        self.assertEqual(
            session.requested_urls,
            [
                "https://ipapi.co/json/",
                "https://ipwho.is/",
            ],
        )

    def test_public_network_rejects_invalid_provider_ip(self):
        # Reviewer finding #1 (Codex): fetch_public_network_info must refuse
        # to surface a CheckResult built around a bogus IP returned by a
        # provider (prevents that raw string from reaching cross_verify URLs).
        session = FakeSession(
            [
                FakeResponse({"ip": "203.0.113.10\nHost: evil", "country": "x"}),
                RuntimeError("secondary down"),
            ]
        )
        result = fetch_public_network_info(session=session)
        self.assertEqual(result.status, "error")
        # Error message must mention the invalid ip attempt
        self.assertIn("invalid public IP", (result.error or "").lower() + result.error)

    def test_public_network_sanitizes_text_fields(self):
        # Control chars (NUL, CR, LF) in free-text fields must be stripped
        # and fields truncated to a safe max length.
        session = FakeSession(
            [
                FakeResponse(
                    {
                        "ip": "203.0.113.10",
                        "country_name": "United\x00States\r\nInjected",
                        "country": "us",
                        "region": "CA",
                        "city": "SF",
                        "org": "Example Org\t\n",
                        "timezone": "America/Los_Angeles",
                    }
                )
            ]
        )
        result = fetch_public_network_info(session=session)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["country"], "UnitedStatesInjected")
        self.assertEqual(result.value["org"], "Example Org")
        self.assertEqual(result.value["country_code"], "US")


class SanitizePublicInfoTests(unittest.TestCase):
    def test_canonicalizes_ip_and_strips_control_chars(self):
        sanitized = _sanitize_public_info({
            "ip": "2606:4700:4700:0:0:0:0:1111",
            "country": "Foo\x00Bar",
        })
        self.assertEqual(sanitized["ip"], "2606:4700:4700::1111")
        self.assertEqual(sanitized["country"], "FooBar")

    def test_invalid_ip_raises(self):
        with self.assertRaises(ValueError):
            _sanitize_public_info({"ip": "not-an-ip"})

    def test_text_field_length_capped(self):
        sanitized = _sanitize_public_info({
            "ip": "1.2.3.4",
            "isp": "a" * 500,
        })
        self.assertLessEqual(len(sanitized["isp"]), 200)
