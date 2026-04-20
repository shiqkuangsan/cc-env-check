import unittest

from checker.analyzer import analyze, compute_purity, compute_summary
from checker.models import CheckResult, DiagnosticReport


def _base(**overrides):
    defaults = dict(
        local={
            "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
            "ipv6": CheckResult(status="warning", value="已禁用", source="socket"),
            "dns_servers": CheckResult(status="ok", value=["8.8.8.8"], source="scutil"),
            "proxy_envs": CheckResult(status="ok", value={}, source="env"),
        },
        public_network=CheckResult(
            status="ok",
            value={"ip": "1.2.3.4", "country": "United States", "timezone": "America/Los_Angeles"},
            source="ipapi.co",
        ),
        reputation={
            "risk": CheckResult(status="ok", value={"risk_score": 5, "risk_level": "low"}, source="proxycheck.io"),
            "abuse": CheckResult(status="ok", value={"appears": False}, source="stopforumspam"),
        },
        timezone=CheckResult(status="ok", value="match", source="comparison"),
    )
    defaults.update(overrides)
    return DiagnosticReport(**defaults)


class AnalyzerTests(unittest.TestCase):
    def test_clean_env_has_no_findings(self):
        findings, summary = analyze(_base())
        self.assertEqual(findings, [])
        self.assertTrue(summary.startswith("✅"))

    def test_anthropic_unreachable_yields_critical(self):
        report = _base(
            anthropic=CheckResult(
                status="error",
                source="tcp-tls",
                value={"reachable": 0, "total": 3},
                error="0/3 Anthropic endpoints reachable",
            )
        )
        findings, summary = analyze(report)
        self.assertTrue(any(f.severity == "critical" for f in findings))
        self.assertTrue(summary.startswith("❌"))

    def test_dns_pollution_error_yields_critical(self):
        report = _base(
            dns_pollution=CheckResult(
                status="error",
                source="dns-pollution",
                value={"local": ["1.1.1.1"], "remote": ["2.2.2.2"]},
                error="mismatch",
            )
        )
        findings, _ = analyze(report)
        self.assertTrue(any("污染" in f.title for f in findings))

    def test_dual_stack_country_mismatch(self):
        report = _base(
            dual_stack=CheckResult(
                status="error",
                source="dual-stack",
                value={"v4": {"country": "United States"}, "v6": {"country": "China"}},
                error="different countries",
            )
        )
        findings, _ = analyze(report)
        self.assertTrue(any("出口归属不一致" in f.title for f in findings))

    def test_proxy_env_but_not_effective(self):
        report = _base(
            proxy_effective=CheckResult(
                status="error",
                source="direct",
                error="proxy env set but effective IP equals direct IP",
            )
        )
        findings, summary = analyze(report)
        self.assertTrue(any("相同" in f.title for f in findings))
        self.assertTrue(summary.startswith("⚠️"))

    def test_local_stub_dns_with_same_region_exit_does_not_warn_overseas(self):
        report = _base(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
                "ipv6": CheckResult(status="warning", value="已禁用", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["127.0.0.1"], source="scutil"),
                "proxy_envs": CheckResult(status="ok", value={"HTTPS_PROXY": "http://127.0.0.1:7890"}, source="env"),
            },
            public_network=CheckResult(
                status="ok",
                value={"ip": "1.2.3.4", "country": "Taiwan", "country_code": "TW", "timezone": "Asia/Taipei"},
                source="ipapi.co",
            ),
            timezone=CheckResult(status="ok", value="match", source="comparison"),
            cf_trace=CheckResult(
                status="ok",
                source="cdn-cgi/trace",
                value={"ip": "1.2.3.4", "loc": "TW", "colo": "KHH"},
            ),
        )
        findings, _ = analyze(report)
        self.assertFalse(any("DNS 走本地路由" in f.title for f in findings))

    def test_local_dns_with_overseas_exit_warns_when_timezone_mismatches(self):
        report = _base(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
                "ipv6": CheckResult(status="warning", value="已禁用", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["192.168.1.1"], source="scutil"),
                "proxy_envs": CheckResult(status="ok", value={"HTTPS_PROXY": "http://127.0.0.1:7890"}, source="env"),
            },
            public_network=CheckResult(
                status="ok",
                value={"ip": "1.2.3.4", "country": "United States", "country_code": "US", "timezone": "America/Los_Angeles"},
                source="ipapi.co",
            ),
            timezone=CheckResult(status="error", value="offset_mismatch", source="comparison"),
        )
        findings, _ = analyze(report)
        self.assertTrue(any("DNS 走本地路由" in f.title for f in findings))

    def test_high_risk_ip(self):
        report = _base(
            reputation={
                "risk": CheckResult(
                    status="error",
                    value={"risk_score": 88, "risk_level": "high"},
                    source="proxycheck.io",
                ),
                "abuse": CheckResult(status="ok", value={"appears": False}, source="stopforumspam"),
            }
        )
        findings, _ = analyze(report)
        self.assertTrue(any("风险分过高" in f.title for f in findings))

    def test_compute_summary_prioritizes_anthropic(self):
        report = _base(
            anthropic=CheckResult(status="error", source="tcp-tls", value={"reachable": 0, "total": 3}),
            dns_pollution=CheckResult(status="error", source="dns-pollution", value={}),
        )
        findings, summary = analyze(report)
        self.assertIn("Anthropic", summary)

    def test_compute_summary_marks_dual_stack_proxy_skip_as_warning(self):
        report = _base(
            dual_stack=CheckResult(
                status="warning",
                source="dual-stack",
                error="dual-stack skipped because proxy-configured env makes family-specific egress ambiguous",
            )
        )
        findings, summary = analyze(report)
        self.assertEqual(findings, [])
        self.assertIn("已跳过双栈检测", summary)

    def test_spamhaus_hit_yields_critical(self):
        report = _base(
            spamhaus_drop=CheckResult(
                status="error",
                source="spamhaus",
                value={"hits": ["1.2.3.0/24 ; SBL1"], "ip": "1.2.3.4"},
            )
        )
        findings, _ = analyze(report)
        self.assertTrue(any(f.severity == "critical" and "Spamhaus" in f.title for f in findings))

    def test_hosting_asn_yields_warning(self):
        report = _base(
            asn_type=CheckResult(
                status="warning",
                source="ipwho.is",
                value={"type": "hosting", "isp": "DigitalOcean"},
            )
        )
        findings, _ = analyze(report)
        self.assertTrue(any(f.severity == "warning" and "数据中心" in f.title for f in findings))

    def test_hosting_asn_with_high_risk_yields_critical(self):
        report = _base(
            asn_type=CheckResult(
                status="warning",
                source="ipwho.is",
                value={"type": "hosting", "isp": "DigitalOcean"},
            ),
            reputation={
                "risk": CheckResult(
                    status="error",
                    value={"risk_score": 85, "risk_level": "high"},
                    source="proxycheck.io",
                ),
                "abuse": CheckResult(status="ok", value={"appears": False}, source="stopforumspam"),
            },
        )
        findings, _ = analyze(report)
        self.assertTrue(any(f.severity == "critical" and "数据中心" in f.title for f in findings))

    def test_cloudflare_colo_mismatch_is_info(self):
        report = _base(
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "1.2.3.4",
                    "country": "United States",
                    "country_code": "US",
                    "timezone": "America/Los_Angeles",
                },
                source="ipapi.co",
            ),
            cf_trace=CheckResult(
                status="ok",
                source="cdn-cgi/trace",
                value={"ip": "1.2.3.4", "loc": "JP", "colo": "NRT"},
            ),
        )
        findings, _ = analyze(report)
        self.assertTrue(any(f.severity == "info" and "Cloudflare" in f.title for f in findings))

    def test_unsupported_region_public_ip_hk_yields_critical(self):
        report = _base(
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "191.101.132.116",
                    "country": "Hong Kong",
                    "country_code": "HK",
                    "timezone": "Asia/Hong_Kong",
                },
                source="ipapi.co",
            ),
        )
        findings, summary = analyze(report)
        self.assertTrue(
            any(
                f.severity == "critical" and "不支持区域" in f.title and "香港" in f.title
                for f in findings
            )
        )
        self.assertIn("不支持区域", summary)

    def test_unsupported_region_public_ip_cn_by_name_yields_critical(self):
        report = _base(
            public_network=CheckResult(
                status="ok",
                value={"ip": "1.2.3.4", "country": "China", "timezone": "Asia/Shanghai"},
                source="ipapi.co",
            ),
        )
        findings, _ = analyze(report)
        self.assertTrue(
            any(
                f.severity == "critical" and "中国大陆" in f.title for f in findings
            )
        )

    def test_api_anthropic_http_403_yields_geo_block_critical(self):
        report = _base(
            anthropic=CheckResult(
                status="ok",
                source="tcp-tls",
                value={
                    "reachable": 1,
                    "total": 1,
                    "endpoints": [
                        {
                            "host": "api.anthropic.com",
                            "port": 443,
                            "reachable": True,
                            "http_status": 403,
                            "tcp_ms": 20,
                            "tls_ms": 100,
                        }
                    ],
                },
            ),
        )
        findings, summary = analyze(report)
        self.assertTrue(
            any(
                f.severity == "critical" and "地理屏蔽" in f.title for f in findings
            )
        )
        self.assertIn("不支持区域", summary)

    def test_geo_block_dedupes_when_public_and_403_both_fire(self):
        report = _base(
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "191.101.132.116",
                    "country": "Hong Kong",
                    "country_code": "HK",
                    "timezone": "Asia/Hong_Kong",
                },
                source="ipapi.co",
            ),
            anthropic=CheckResult(
                status="ok",
                source="tcp-tls",
                value={
                    "reachable": 1,
                    "total": 1,
                    "endpoints": [
                        {
                            "host": "api.anthropic.com",
                            "port": 443,
                            "reachable": True,
                            "http_status": 403,
                        }
                    ],
                },
            ),
        )
        findings, _ = analyze(report)
        geo_blocks = [
            f
            for f in findings
            if f.severity == "critical"
            and ("不支持区域" in f.title or "地理屏蔽" in f.title)
        ]
        self.assertEqual(len(geo_blocks), 1)
        merged = geo_blocks[0]
        self.assertIn("香港", merged.title)
        self.assertIn("api.anthropic.com 返回 403", merged.advice)
        self.assertIn("public_network", merged.related)
        self.assertIn("anthropic", merged.related)

    def test_cf_trace_loc_hk_without_public_match_yields_info(self):
        report = _base(
            public_network=CheckResult(
                status="ok",
                value={
                    "ip": "1.2.3.4",
                    "country": "United States",
                    "country_code": "US",
                    "timezone": "America/Los_Angeles",
                },
                source="ipapi.co",
            ),
            cf_trace=CheckResult(
                status="ok",
                source="cdn-cgi/trace",
                value={"ip": "1.2.3.4", "loc": "HK", "colo": "HKG"},
            ),
        )
        findings, _ = analyze(report)
        self.assertTrue(
            any(
                f.severity == "info" and "Cloudflare" in f.title for f in findings
            )
        )

    def test_special_range_hit_yields_critical(self):
        report = _base(
            special_range=CheckResult(
                status="error",
                source="special-range",
                value={"kind": "benchmarking", "label": "Benchmarking", "is_special": True},
            )
        )
        findings, summary = analyze(report)
        self.assertTrue(any(f.severity == "critical" and "特殊用途地址" in f.title for f in findings))
        self.assertTrue(summary.startswith("❌"))

    def test_rpki_invalid_yields_error(self):
        report = _base(
            rpki=CheckResult(
                status="error",
                source="rpki",
                value={"status": "invalid_asn", "validator": "routinator"},
                error="RPKI invalid_asn",
            )
        )
        findings, _ = analyze(report)
        self.assertTrue(any(f.severity == "error" and "RPKI" in f.title for f in findings))

    def test_compute_purity_inconclusive_when_asn_type_missing(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "", "isp": "Chunghwa Telecom"},
            ),
            network_info=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"prefix": "1.2.3.0/24", "asns": ["12345"]},
            ),
            routing_status=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"announced": True, "origins": ["12345"], "visibility": {"v4_seen": 100, "v4_total": 100}},
            ),
        )
        verdict, confidence = compute_purity(report, [])
        self.assertEqual(verdict, "inconclusive")
        self.assertEqual(confidence, "medium")

    def test_compute_purity_high_risk_when_bgp_origins_disagree(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "isp", "isp": "Example Telecom"},
            ),
            spamhaus_drop=CheckResult(
                status="ok",
                source="spamhaus",
                value={"hits": [], "ip": "1.2.3.4"},
            ),
            network_info=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"prefix": "1.2.3.0/24", "asns": ["12345"]},
            ),
            routing_status=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"announced": True, "origins": ["54321"], "visibility": {"v4_seen": 100, "v4_total": 100}},
            ),
            rpki=CheckResult(
                status="ok",
                source="RIPEstat",
                value={"status": "valid"},
            ),
            reputation={
                "risk": CheckResult(
                    status="ok",
                    value={"risk_score": 5, "risk_level": "low"},
                    source="proxycheck.io",
                ),
                "abuse": CheckResult(status="ok", value={"appears": False}, source="stopforumspam"),
            },
        )
        verdict, confidence = compute_purity(report, [])
        self.assertEqual(verdict, "high-risk")
        self.assertEqual(confidence, "high")

    def test_compute_summary_inconclusive_high_confidence_stays_warning(self):
        report = _base()
        summary = compute_summary(
            report,
            [],
            purity_verdict="inconclusive",
            purity_confidence="high",
        )
        self.assertTrue(summary.startswith("⚠️"))
        self.assertIn("灰区", summary)

    def test_compute_summary_inconclusive_low_confidence_keeps_signal_hint(self):
        report = _base()
        summary = compute_summary(
            report,
            [],
            purity_verdict="inconclusive",
            purity_confidence="low",
        )
        self.assertIn("关键信号不足", summary)
