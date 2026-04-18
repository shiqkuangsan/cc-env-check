import unittest

from cc_env_check.models import CheckResult, DiagnosticReport
from cc_env_check.renderers import build_json_payload, render_table


class RendererTests(unittest.TestCase):
    def test_build_json_payload_contains_status_source_and_error(self):
        report = DiagnosticReport(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.0.2", source="socket"),
            },
            public_network=CheckResult(
                status="error",
                error="all providers failed",
                source="ipapi.co",
            ),
            reputation={
                "risk": CheckResult(status="ok", value="low", source="proxycheck.io"),
            },
            timezone=CheckResult(status="warning", value="offset_only_match", source="comparison"),
            warnings=["public lookup failed"],
        )

        payload = build_json_payload(report)

        self.assertEqual(payload["local"]["lan_ip"]["status"], "ok")
        self.assertEqual(payload["public_network"]["error"], "all providers failed")
        self.assertEqual(payload["reputation"]["risk"]["source"], "proxycheck.io")
        self.assertEqual(payload["warnings"], ["public lookup failed"])

    def test_render_table_keeps_warning_error_text_visible(self):
        report = DiagnosticReport(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.0.2", source="socket"),
                "ipv6": CheckResult(status="warning", value="已禁用", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["127.0.0.1"], source="resolv.conf"),
                "proxy_envs": CheckResult(
                    status="ok",
                    value={
                        "HTTP_PROXY": "http://127.0.0.1:7890",
                        "HTTPS_PROXY": "http://127.0.0.1:7890",
                    },
                    source="env",
                ),
            },
            public_network=CheckResult(status="error", error="lookup failed", source="ipapi.co"),
            reputation={
                "risk": CheckResult(
                    status="warning",
                    source="internal",
                    error="skipped because public network lookup failed",
                ),
                "abuse": CheckResult(
                    status="warning",
                    source="internal",
                    error="skipped because public network lookup failed",
                ),
            },
            timezone=CheckResult(
                status="warning",
                value="public_timezone_unavailable",
                source="comparison",
                error="public network lookup failed",
            ),
            warnings=["public lookup failed"],
            cli_timezone=CheckResult(
                status="ok",
                source="system",
                value={"name": "CST", "offset_seconds": 28800},
            ),
            metadata={"platform": "Darwin", "python": "3.9.6"},
        )

        rendered = render_table(report)

        self.assertIn("skipped because public network lookup failed", rendered)
        self.assertIn("HTTP_PROXY", rendered)
        self.assertIn("HTTPS_PROXY", rendered)

    def test_render_table_public_only_does_not_claim_proxy_unused(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "203.0.113.10",
                    "country": "United States",
                    "region": "California",
                    "city": "San Francisco",
                    "isp": "Example ISP",
                    "org": "Example Org",
                    "timezone": "America/Los_Angeles",
                    "source": "ipapi.co",
                },
                source="ipapi.co",
            ),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            warnings=[],
            metadata={"platform": "Darwin", "python": "3.9.6"},
        )

        rendered = render_table(report)

        self.assertIn("公网 IP", rendered)
        self.assertNotIn("[未使用代理]", rendered)
