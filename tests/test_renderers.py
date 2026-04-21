import unittest

from checker.models import CheckResult, DiagnosticReport
from checker.renderers import build_json_payload, cross_verify_urls, render_markdown, render_table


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

    def test_render_table_explains_local_stub_dns_and_tun_proxy_probe(self):
        report = DiagnosticReport(
            local={
                "dns_servers": CheckResult(status="ok", value=["127.0.0.1"], source="scutil"),
                "proxy_envs": CheckResult(status="ok", value={"HTTPS_PROXY": "http://127.0.0.1:7890"}, source="env"),
            },
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "203.0.113.10",
                    "country": "Taiwan",
                    "region": "Taipei",
                    "city": "Taipei",
                    "isp": "Example ISP",
                    "org": "Example Org",
                    "timezone": "Asia/Taipei",
                    "source": "ipapi.co",
                },
                source="ipapi.co",
            ),
            reputation={},
            timezone=CheckResult(status="ok", value="match", source="comparison"),
            warnings=[],
            dns_pollution=CheckResult(
                status="warning",
                source="dns-pollution",
                value={"local": ["203.0.113.1"], "remote": ["160.79.104.10"]},
                error="local stub resolver differs from DoH",
                details={"reason": "local_stub_mismatch"},
            ),
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig",
                value={"detected": True, "interfaces": ["utun0"]},
            ),
            proxy_effective=CheckResult(
                status="warning",
                source="direct",
                value={"proxied_ip": "203.0.113.10", "direct_ip": "203.0.113.10"},
                error="direct probe likely intercepted by TUN",
                details={"reason": "tun_intercept"},
            ),
            metadata={"platform": "Darwin", "python": "3.9.6"},
        )

        rendered = render_table(report)

        self.assertIn("dnsmasq / fake-ip / TUN", rendered)
        self.assertIn("TUN 模式", rendered)
        self.assertIn("结果不具判定力", rendered)

    def test_render_table_marks_dual_stack_proxy_skip(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="warning", source="skipped"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            dual_stack=CheckResult(
                status="warning",
                source="dual-stack",
                error="dual-stack skipped because proxy-configured env makes family-specific egress ambiguous",
            ),
            metadata={"platform": "Darwin", "python": "3.9.6"},
        )

        rendered = render_table(report)

        self.assertIn("双栈对比", rendered)
        self.assertIn("已跳过", rendered)
        self.assertIn("代理环境", rendered)

    def test_render_table_summarizes_many_utun_interfaces(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="warning", source="skipped"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig",
                value={"detected": True, "interfaces": [f"utun{i}" for i in range(9)]},
            ),
            metadata={"platform": "Darwin", "python": "3.9.6"},
        )

        rendered = render_table(report)

        self.assertIn("9 个 utun 接口", rendered)
        self.assertNotIn("utun0, utun1, utun2, utun3", rendered)

    def test_build_json_payload_includes_purity_v2_fields(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="ok", value={"ip": "8.8.8.8"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            special_range=CheckResult(
                status="ok",
                source="special-range",
                value={"kind": "public", "label": "Public", "is_special": False},
            ),
            network_info=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"prefix": "8.8.8.0/24", "asns": ["15169"]},
            ),
            rir=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"resource": "8.8.8.8/32", "rirs": ["ARIN"]},
            ),
            routing_status=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"announced": True, "origins": ["15169"]},
            ),
            rpki=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"status": "valid"},
            ),
            purity_verdict="likely-isp-native",
            purity_confidence="high",
        )

        payload = build_json_payload(report)

        self.assertEqual(payload["special_range"]["value"]["kind"], "public")
        self.assertEqual(payload["network_info"]["value"]["prefix"], "8.8.8.0/24")
        self.assertEqual(payload["rir"]["value"]["rirs"], ["ARIN"])
        self.assertEqual(payload["routing_status"]["value"]["announced"], True)
        self.assertEqual(payload["rpki"]["value"]["status"], "valid")
        self.assertEqual(payload["purity_verdict"], "likely-isp-native")
        self.assertEqual(payload["purity_confidence"], "high")


class CrossVerifyTests(unittest.TestCase):
    def test_urls_contain_ip(self):
        urls = cross_verify_urls("1.2.3.4")
        self.assertIn("ping0", urls)
        self.assertIn("ippure", urls)
        self.assertIn("scamalytics", urls)
        self.assertTrue(all("1.2.3.4" in url for url in urls.values()))

    def test_empty_ip_returns_empty(self):
        self.assertEqual(cross_verify_urls(""), {})

    def test_invalid_ip_returns_empty(self):
        # Reviewer finding #1 (Codex): raw provider fields were spliced into
        # URL paths without validation — a contaminated IP string like
        # "1.2.3.4\r\nHost: evil" would flow through. Validate via ipaddress.
        self.assertEqual(cross_verify_urls("not-an-ip"), {})
        self.assertEqual(cross_verify_urls("1.2.3.4\nHost: evil.com"), {})
        self.assertEqual(cross_verify_urls("1.2.3.4 foo"), {})

    def test_ipv6_is_canonicalized_in_urls(self):
        # Provider may return uncompressed IPv6; url path must be canonical.
        urls = cross_verify_urls("2606:4700:4700:0:0:0:0:1111")
        self.assertTrue(urls)
        self.assertIn("2606:4700:4700::1111", urls["ping0"])
        self.assertNotIn("0:0:0:0:0", urls["ping0"])

    def test_json_payload_includes_cross_verify(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="ok", value={"ip": "8.8.8.8"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
        )
        payload = build_json_payload(report)
        self.assertIn("cross_verify_urls", payload)
        self.assertIn("8.8.8.8", payload["cross_verify_urls"]["ping0"])

    def test_markdown_render_includes_cross_verify_section(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="ok", value={"ip": "8.8.8.8"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            metadata={"platform": "Darwin", "python": "3.11"},
        )
        md = render_markdown(report)
        self.assertIn("交叉验证", md)
        self.assertIn("ping0.cc/ip/8.8.8.8", md)

    def test_en_render_contains_no_leftover_chinese_phrases(self):
        # Reviewer finding #4: _ipv6_hint / _public_ip_hint used to hardcode
        # Chinese phrases. render_markdown(lang="en") must not leak them.
        report = DiagnosticReport(
            local={
                "ipv6": CheckResult(status="ok", value="2408:843e::1", source="socket"),
                "proxy_envs": CheckResult(
                    status="ok",
                    value={"HTTPS_PROXY": "http://127.0.0.1:7890"},
                    source="env",
                ),
            },
            public_network=CheckResult(status="ok", value={"ip": "8.8.8.8"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            metadata={"platform": "Darwin", "python": "3.11"},
        )
        md = render_markdown(report, lang="en")
        for forbidden in (
            "IPv4 走代理但 IPv6 可能裸奔",
            "防裸奔",
            "已使用代理",
            "未使用代理",
        ):
            self.assertNotIn(forbidden, md, f"{forbidden} leaked into lang=en output")

    def test_table_render_includes_cross_verify_section(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="ok", value={"ip": "8.8.8.8"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            metadata={"platform": "Darwin", "python": "3.11"},
        )
        out = render_table(report)
        self.assertIn("交叉验证", out)
        self.assertIn("ping0.cc/ip/8.8.8.8", out)
