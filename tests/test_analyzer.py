import unittest

from cc_env_check.analyzer import analyze, compute_summary
from cc_env_check.models import CheckResult, DiagnosticReport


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
