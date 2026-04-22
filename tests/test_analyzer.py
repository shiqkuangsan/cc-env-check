import unittest

from checker.analyzer import (
    analyze,
    classify_dns_servers,
    classify_ipv6,
    classify_mtu,
    compute_dimension_status,
    compute_purity,
    compute_summary,
)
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

    def test_compute_purity_likely_proxy_when_cf_warp_on(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "isp", "isp": "Example Telecom"},
            ),
            spamhaus_drop=CheckResult(
                status="ok", source="spamhaus", value={"hits": [], "ip": "1.2.3.4"}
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
            rpki=CheckResult(status="ok", source="RIPEstat", value={"status": "valid"}),
            cf_trace=CheckResult(
                status="ok",
                source="cloudflare",
                value={"ip": "1.2.3.4", "loc": "US", "warp": "on", "gateway": "off"},
            ),
        )
        verdict, _confidence = compute_purity(report, [])
        self.assertEqual(verdict, "likely-proxy")

    def test_compute_purity_likely_proxy_when_cf_gateway_on(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "isp", "isp": "Example Telecom"},
            ),
            spamhaus_drop=CheckResult(
                status="ok", source="spamhaus", value={"hits": [], "ip": "1.2.3.4"}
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
            rpki=CheckResult(status="ok", source="RIPEstat", value={"status": "valid"}),
            cf_trace=CheckResult(
                status="ok",
                source="cloudflare",
                value={"ip": "1.2.3.4", "loc": "US", "warp": "off", "gateway": "on"},
            ),
        )
        verdict, _confidence = compute_purity(report, [])
        self.assertEqual(verdict, "likely-proxy")

    def test_compute_purity_likely_proxy_when_tun_intercepting(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "isp", "isp": "Example Telecom"},
            ),
            spamhaus_drop=CheckResult(
                status="ok", source="spamhaus", value={"hits": [], "ip": "1.2.3.4"}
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
            rpki=CheckResult(status="ok", source="RIPEstat", value={"status": "valid"}),
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig+route",
                value={"mode": "intercepting", "detected": True, "interfaces": ["utun5"], "route_interface": "utun5"},
            ),
        )
        verdict, _confidence = compute_purity(report, [])
        self.assertEqual(verdict, "likely-proxy")

    def test_analyze_adds_warning_for_cf_warp_on(self):
        report = _base(
            cf_trace=CheckResult(
                status="ok",
                source="cloudflare",
                value={"ip": "1.2.3.4", "loc": "US", "warp": "on", "gateway": "off"},
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "Cloudflare" in f.title and "WARP" in f.title]
        self.assertTrue(matches, "expected a warning finding for cf_warp=on")
        self.assertEqual(matches[0].severity, "warning")

    def test_analyze_adds_warning_for_tun_intercepting(self):
        report = _base(
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig+route",
                value={"mode": "intercepting", "detected": True, "interfaces": ["utun5"], "route_interface": "utun5"},
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "TUN 接管" in f.title]
        self.assertTrue(matches, "expected TUN-intercepting warning finding")
        self.assertEqual(matches[0].severity, "warning")

    def test_compute_summary_surfaces_likely_proxy(self):
        report = _base()
        summary = compute_summary(
            report,
            [],
            purity_verdict="likely-proxy",
            purity_confidence="high",
        )
        self.assertIn("代理", summary)
        self.assertIn("⚠️", summary)

    def test_compute_summary_likely_proxy_wins_over_dual_stack_skipped(self):
        # Reviewer finding #3: when both apply, the more specific likely-proxy
        # message should surface instead of the dual-stack-skipped fallback.
        report = _base(
            dual_stack=CheckResult(
                status="warning",
                source="dual-stack",
                value=None,
                error="dual-stack skipped because proxy-configured env makes family-specific egress ambiguous",
            ),
        )
        summary = compute_summary(
            report,
            [],
            purity_verdict="likely-proxy",
            purity_confidence="high",
        )
        self.assertIn("代理", summary)
        self.assertNotIn("已跳过双栈", summary)

    def test_analyze_emits_fake_ip_warning_from_dns_pollution(self):
        report = _base(
            dns_pollution=CheckResult(
                status="warning",
                source="dns-pollution",
                value={
                    "hostname": "api.anthropic.com",
                    "local": ["198.18.0.9", "198.18.0.10"],
                    "remote": ["160.79.104.10"],
                },
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "fake-ip" in f.title]
        self.assertTrue(matches, "fake-ip warning should fire when DNS resolves into 198.18/15")
        self.assertEqual(matches[0].severity, "warning")

    def test_analyze_emits_fake_ip_warning_from_dns_servers(self):
        report = _base(
            local={
                "dns_servers": CheckResult(
                    status="ok", source="scutil", value=["198.18.0.1", "8.8.8.8"]
                ),
            },
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "fake-ip" in f.title]
        self.assertTrue(matches)

    def test_compute_purity_likely_proxy_when_fake_ip_detected(self):
        report = _base(
            asn_type=CheckResult(
                status="ok",
                source="ipwho.is",
                value={"type": "isp", "isp": "Example Telecom"},
            ),
            spamhaus_drop=CheckResult(
                status="ok", source="spamhaus", value={"hits": [], "ip": "1.2.3.4"}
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
            rpki=CheckResult(status="ok", source="RIPEstat", value={"status": "valid"}),
            dns_pollution=CheckResult(
                status="warning",
                source="dns-pollution",
                value={
                    "hostname": "api.anthropic.com",
                    "local": ["198.18.0.5"],
                    "remote": ["160.79.104.10"],
                },
            ),
        )
        verdict, _confidence = compute_purity(report, [])
        self.assertEqual(verdict, "likely-proxy")

    def test_classify_dns_servers_all_private_returns_local_gateway(self):
        result = classify_dns_servers(["192.168.1.1"])
        self.assertEqual(result["dominant"], "local-gateway")

    def test_classify_dns_servers_public_resolver_wellknown(self):
        result = classify_dns_servers(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(result["dominant"], "public-resolver")

    def test_classify_dns_servers_loopback_is_local_stub(self):
        result = classify_dns_servers(["127.0.0.1"])
        self.assertEqual(result["dominant"], "local-stub")

    def test_classify_dns_servers_fake_ip_wins_mixed(self):
        result = classify_dns_servers(["192.168.1.1", "198.18.0.5"])
        self.assertEqual(result["dominant"], "fake-ip")

    def test_classify_dns_servers_unknown_public_is_isp_or_custom(self):
        result = classify_dns_servers(["75.75.75.75"])
        self.assertEqual(result["dominant"], "isp-or-custom")
        self.assertEqual(result["categories"]["75.75.75.75"], "isp-or-custom")

    def test_classify_dns_servers_ipv6_uncompressed_matches_well_known(self):
        # Reviewer finding #4 (Codex): _classify_dns_ip was comparing the
        # raw input string against WELL_KNOWN_PUBLIC_DNS; an uncompressed
        # representation of the same Cloudflare resolver used to fall
        # through to "isp-or-custom".
        result = classify_dns_servers(["2606:4700:4700:0:0:0:0:1111"])
        self.assertEqual(result["dominant"], "public-resolver")

    def test_classify_ipv6_gua_native(self):
        self.assertEqual(classify_ipv6("2408:8656::1"), "gua-native")
        self.assertEqual(classify_ipv6("2a00:1450:4001::100a"), "gua-native")

    def test_classify_ipv6_6to4(self):
        self.assertEqual(classify_ipv6("2002:c0a8:0101::1"), "6to4")

    def test_classify_ipv6_teredo(self):
        self.assertEqual(classify_ipv6("2001:0:ffff::1"), "teredo")

    def test_classify_ipv6_ula(self):
        self.assertEqual(classify_ipv6("fd00::1"), "ula")

    def test_classify_ipv6_link_local(self):
        self.assertEqual(classify_ipv6("fe80::1"), "link-local")

    def test_classify_ipv6_empty_and_invalid(self):
        self.assertEqual(classify_ipv6(""), "none")
        self.assertEqual(classify_ipv6("not-an-ip"), "invalid")

    def test_classify_mtu_known_values(self):
        self.assertEqual(classify_mtu(1500), "Ethernet")
        self.assertEqual(classify_mtu(1492), "PPPoE")
        self.assertEqual(classify_mtu(1420), "WireGuard")
        self.assertEqual(classify_mtu(1380), "IPsec")
        self.assertEqual(classify_mtu(1280), "IPv6 min MTU")

    def test_classify_mtu_unknown_returns_empty(self):
        self.assertEqual(classify_mtu(1234), "")
        self.assertEqual(classify_mtu(None), "")

    def test_classify_dns_servers_mixed_public_and_private(self):
        result = classify_dns_servers(["192.168.1.1", "8.8.8.8"])
        self.assertEqual(result["dominant"], "mixed")

    def test_analyze_emits_info_for_locale_region_mismatch(self):
        report = _base(
            system_locale=CheckResult(
                status="ok",
                source="defaults",
                value={"primary": "zh-Hans-CN", "language": "zh", "region": "CN", "languages": ["zh-Hans-CN"]},
            ),
            public_network=CheckResult(
                status="ok",
                value={"ip": "1.2.3.4", "country": "United States", "country_code": "US"},
                source="ipapi.co",
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "系统语言" in f.title and "公网" in f.title]
        self.assertTrue(matches)
        self.assertEqual(matches[0].severity, "info")

    def test_analyze_no_locale_finding_when_regions_match(self):
        report = _base(
            system_locale=CheckResult(
                status="ok",
                source="defaults",
                value={"primary": "en-US", "language": "en", "region": "US", "languages": ["en-US"]},
            ),
            public_network=CheckResult(
                status="ok",
                value={"ip": "1.2.3.4", "country": "United States", "country_code": "US"},
                source="ipapi.co",
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "系统语言" in f.title]
        self.assertEqual(matches, [])

    def test_analyze_ignores_non_fake_ip_addresses(self):
        report = _base(
            dns_pollution=CheckResult(
                status="ok",
                source="dns-pollution",
                value={
                    "hostname": "api.anthropic.com",
                    "local": ["160.79.104.10"],
                    "remote": ["160.79.104.10"],
                },
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "fake-ip" in f.title]
        self.assertEqual(matches, [])

    def test_fake_ip_does_not_flag_legitimate_28_slash_8_dod_range(self):
        # 28.0.0.0/8 is a real, routed US DoD allocation, not a fake-ip range.
        report = _base(
            dns_pollution=CheckResult(
                status="ok",
                source="dns-pollution",
                value={
                    "hostname": "api.anthropic.com",
                    "local": ["28.1.2.3"],
                    "remote": ["28.1.2.3"],
                },
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "fake-ip" in f.title]
        self.assertEqual(matches, [], "28.0.0.0/8 is a legitimate public range, not fake-ip")

    def test_fake_ip_does_not_flag_class_e_range(self):
        # 240.0.0.0/4 is reserved class E; it should not be treated as fake-ip.
        report = _base(
            dns_pollution=CheckResult(
                status="ok",
                source="dns-pollution",
                value={
                    "hostname": "api.anthropic.com",
                    "local": ["240.1.2.3"],
                    "remote": ["240.1.2.3"],
                },
            ),
        )
        findings, _summary = analyze(report)
        matches = [f for f in findings if "fake-ip" in f.title]
        self.assertEqual(matches, [])


class FindingClassificationTests(unittest.TestCase):
    """FR-006: Finding 应携带 is_expected / action_type 机器可读分类。"""

    def test_proxy_eq_direct_under_tun_is_expected_ignore(self):
        report = _base(
            proxy_effective=CheckResult(
                status="error",
                source="direct",
                error="proxy env set but effective IP equals direct IP",
            ),
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig+route",
                value={"mode": "intercepting", "detected": True, "interfaces": ["utun5"], "route_interface": "utun5"},
            ),
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "代理出口 IP" in f.title), None)
        self.assertIsNotNone(match)
        self.assertTrue(match.is_expected)
        self.assertEqual(match.expected_reason, "proxy_routed")
        self.assertEqual(match.action_type, "ignore")

    def test_proxy_eq_direct_without_tun_is_real_problem(self):
        report = _base(
            proxy_effective=CheckResult(
                status="error",
                source="direct",
                error="proxy env set but effective IP equals direct IP",
            ),
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "代理出口 IP" in f.title), None)
        self.assertIsNotNone(match)
        self.assertFalse(match.is_expected)
        self.assertEqual(match.action_type, "change-proxy")

    def test_dns_stub_mismatch_expected_under_fake_ip(self):
        report = _base(
            dns_pollution=CheckResult(
                status="warning",
                source="dns-pollution",
                value={"hostname": "api.anthropic.com", "local": ["198.18.0.5"], "remote": ["1.2.3.4"]},
                details={"reason": "local_stub_mismatch"},
            ),
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "DNS stub" in f.title), None)
        self.assertIsNotNone(match)
        self.assertTrue(match.is_expected)
        self.assertEqual(match.action_type, "ignore")

    def test_fake_ip_finding_is_expected_by_design(self):
        report = _base(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
                "ipv6": CheckResult(status="warning", value="已禁用", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["198.18.0.1"], source="scutil"),
                "proxy_envs": CheckResult(status="ok", value={}, source="env"),
            },
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "fake-ip" in f.title), None)
        self.assertIsNotNone(match)
        self.assertTrue(match.is_expected)
        self.assertEqual(match.expected_reason, "fake_ip_by_design")
        self.assertEqual(match.action_type, "ignore")

    def test_ipv6_leak_action_is_enable_ipv6_proxy(self):
        report = _base(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
                "ipv6": CheckResult(status="ok", value="2408:843e:890::1", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["8.8.8.8"], source="scutil"),
                "proxy_envs": CheckResult(
                    status="ok",
                    value={"HTTPS_PROXY": "http://127.0.0.1:7890"},
                    source="env",
                ),
            },
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "IPv6 可能直连" in f.title), None)
        self.assertIsNotNone(match)
        self.assertEqual(match.action_type, "enable-ipv6-proxy")
        self.assertFalse(match.is_expected)

    def test_high_risk_ip_action_is_change_node(self):
        report = _base(
            reputation={
                "risk": CheckResult(
                    status="error",
                    value={"risk_score": 85, "risk_level": "high"},
                    source="proxycheck.io",
                ),
                "abuse": CheckResult(status="ok", value={"appears": False}, source="stopforumspam"),
            }
        )
        findings, _summary = analyze(report)
        match = next((f for f in findings if "风险分过高" in f.title), None)
        self.assertIsNotNone(match)
        self.assertEqual(match.action_type, "change-node")
        self.assertFalse(match.is_expected)

    def test_compute_summary_excludes_expected_warnings(self):
        report = _base()
        from checker.models import Finding

        findings = [
            Finding(
                severity="warning",
                title="本地 DNS stub 与 DoH 结果不同",
                advice="",
                is_expected=True,
                expected_reason="proxy_routed",
                action_type="ignore",
            ),
        ]
        summary = compute_summary(report, findings)
        self.assertNotIn("需关注警告", summary)
        self.assertIn("✅", summary)

    def test_finding_to_dict_includes_action_type(self):
        from checker.models import Finding

        finding = Finding(
            severity="warning",
            title="x",
            advice="y",
            is_expected=True,
            expected_reason="proxy_routed",
            action_type="ignore",
        )
        payload = finding.to_dict()
        self.assertEqual(payload["action_type"], "ignore")
        self.assertTrue(payload["is_expected"])
        self.assertEqual(payload["expected_reason"], "proxy_routed")


class DimensionStatusTests(unittest.TestCase):
    """FR-007-A: 五维状态字典"""

    def test_clean_env_all_ok(self):
        report = _base(
            anthropic=CheckResult(
                status="ok",
                source="probe",
                value={"endpoints": [{"host": "api.anthropic.com", "tls_ms": 200, "reachable": True}]},
            ),
            tun_mode=CheckResult(status="ok", source="ifconfig", value={"mode": "none"}),
            dns_pollution=CheckResult(status="ok", source="doh", value={"local": ["1.2.3.4"], "remote": ["1.2.3.4"]}),
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["ipv4"], "ok")
        self.assertEqual(status["dns"], "ok")
        self.assertEqual(status["tun"], "ok")
        self.assertEqual(status["anthropic"], "ok")

    def test_tun_intercepting_marks_error(self):
        report = _base(
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig",
                value={"mode": "intercepting", "route_interface": "utun5"},
            ),
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["tun"], "error")
        self.assertEqual(status["ipv4"], "warn")  # proxy routed

    def test_ipv6_gua_with_proxy_env_is_leak_warn(self):
        report = _base(
            local={
                "lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket"),
                "ipv6": CheckResult(status="ok", value="2408:843e:890::1", source="socket"),
                "dns_servers": CheckResult(status="ok", value=["8.8.8.8"], source="scutil"),
                "proxy_envs": CheckResult(
                    status="ok",
                    value={"HTTPS_PROXY": "http://127.0.0.1:7890"},
                    source="env",
                ),
            },
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["ipv6"], "warn")

    def test_anthropic_slow_tls_marks_warn(self):
        report = _base(
            anthropic=CheckResult(
                status="ok",
                source="probe",
                value={"endpoints": [{"host": "api.anthropic.com", "tls_ms": 5143, "reachable": True}]},
            ),
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["anthropic"], "warn")

    def test_anthropic_all_unreachable_marks_error(self):
        report = _base(
            anthropic=CheckResult(
                status="error",
                source="probe",
                value={"endpoints": []},
            ),
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["anthropic"], "error")

    def test_dns_pollution_marks_warn(self):
        report = _base(
            dns_pollution=CheckResult(
                status="warning",
                source="dns-pollution",
                value={"hostname": "x", "local": ["198.18.0.5"], "remote": ["1.2.3.4"]},
                details={"reason": "local_stub_mismatch"},
            ),
        )
        status = compute_dimension_status(report, [])
        self.assertEqual(status["dns"], "warn")


class AnthropicPerEndpointTests(unittest.TestCase):
    """FR-007-B: 每个异常端点应有独立 Finding"""

    def test_slow_endpoint_yields_dedicated_warning_finding(self):
        report = _base(
            anthropic=CheckResult(
                status="warning",
                source="probe",
                value={
                    "endpoints": [
                        {"host": "api.anthropic.com", "tls_ms": 5143, "reachable": True, "http_status": 404},
                        {"host": "claude.ai", "tls_ms": 300, "reachable": True, "http_status": 302},
                    ]
                },
            ),
        )
        findings, _summary = analyze(report)
        slow = [f for f in findings if "api.anthropic.com" in f.title and "偏慢" in f.title]
        self.assertEqual(len(slow), 1)
        self.assertEqual(slow[0].action_type, "change-node")
        self.assertIn("5143", slow[0].title)

    def test_unreachable_endpoint_yields_dedicated_error_finding(self):
        report = _base(
            anthropic=CheckResult(
                status="warning",
                source="probe",
                value={
                    "endpoints": [
                        {"host": "api.anthropic.com", "reachable": False},
                        {"host": "claude.ai", "tls_ms": 200, "reachable": True, "http_status": 302},
                    ]
                },
            ),
        )
        findings, _summary = analyze(report)
        down = [f for f in findings if "api.anthropic.com" in f.title and "连接失败" in f.title]
        self.assertEqual(len(down), 1)
        self.assertEqual(down[0].severity, "error")
