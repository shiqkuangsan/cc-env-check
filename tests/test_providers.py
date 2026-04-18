import unittest

from claude_check.providers import fetch_public_network_info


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
