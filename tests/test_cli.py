import importlib
import unittest
from unittest.mock import patch

from checker.cli import _expand_checks, apply_contextual_interpretation, build_report, calculate_exit_code, main
from checker.models import CheckResult, DiagnosticReport


class CLITests(unittest.TestCase):
    def test_package_root_exposes_main(self):
        module = importlib.import_module("checker")
        self.assertTrue(callable(module.main))

    def test_package_main_exposes_main(self):
        module = importlib.import_module("checker.__main__")
        self.assertTrue(callable(module.main))

    def test_calculate_exit_code_returns_non_zero_when_critical_checks_fail(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="error", error="lookup failed", source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="unknown", source="comparison"),
            warnings=["public lookup failed"],
        )

        self.assertEqual(calculate_exit_code(report), 1)

    def test_calculate_exit_code_returns_zero_for_success_and_warnings(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(
                status="ok",
                value={"ip": "203.0.113.10"},
                source="ipwho.is",
            ),
            reputation={},
            timezone=CheckResult(status="warning", value="offset_only_match", source="comparison"),
            warnings=[],
        )

        self.assertEqual(calculate_exit_code(report), 0)

    @patch("checker.cli.fetch_stopforumspam")
    @patch("checker.cli.fetch_proxycheck_risk")
    @patch("checker.cli.fetch_public_network_info")
    def test_build_report_reputation_check_fetches_public_network_dependency(
        self,
        mock_public,
        mock_risk,
        mock_abuse,
    ):
        mock_public.return_value = CheckResult(
            status="ok",
            value={"ip": "203.0.113.10", "timezone": "Asia/Taipei"},
            source="ipapi.co",
        )
        mock_risk.return_value = CheckResult(status="ok", value={"risk_score": 5}, source="proxycheck.io")
        mock_abuse.return_value = CheckResult(status="ok", value={"appears": False}, source="stopforumspam")

        report = build_report(check="reputation", progress=lambda _: None)

        self.assertEqual(report.public_network.status, "ok")
        self.assertIn("risk", report.reputation)
        self.assertIn("abuse", report.reputation)
        mock_public.assert_called_once()
        mock_risk.assert_called_once_with("203.0.113.10", session=unittest.mock.ANY)
        mock_abuse.assert_called_once_with("203.0.113.10", session=unittest.mock.ANY)

    @patch("checker.cli.compare_timezones")
    @patch("checker.cli.collect_cli_timezone")
    @patch("checker.cli.fetch_public_network_info")
    def test_build_report_timezone_check_fetches_public_network_dependency(
        self,
        mock_public,
        mock_cli_timezone,
        mock_compare,
    ):
        mock_public.return_value = CheckResult(
            status="ok",
            value={"ip": "203.0.113.10", "timezone": "Asia/Taipei"},
            source="ipapi.co",
        )
        mock_cli_timezone.return_value = CheckResult(
            status="ok",
            source="env",
            value={"name": "Asia/Taipei", "is_iana": True, "offset_seconds": 28800},
        )
        mock_compare.return_value = CheckResult(status="ok", value="match", source="comparison")

        report = build_report(check="timezone", progress=lambda _: None)

        self.assertEqual(report.public_network.status, "ok")
        self.assertEqual(report.timezone.value, "match")
        mock_public.assert_called_once()
        mock_compare.assert_called_once()

    @patch("checker.cli.fetch_proxy_effective")
    @patch("checker.cli.fetch_public_network_info")
    def test_build_report_proxy_effective_check_fetches_dependencies(
        self,
        mock_public,
        mock_proxy_effective,
    ):
        mock_public.return_value = CheckResult(
            status="ok",
            value={"ip": "203.0.113.10", "timezone": "Asia/Taipei"},
            source="ipapi.co",
        )
        mock_proxy_effective.return_value = CheckResult(
            status="ok",
            value={"proxied_ip": "203.0.113.10", "direct_ip": "198.51.100.20"},
            source="direct",
        )

        report = build_report(
            check="proxy-effective",
            env={"HTTPS_PROXY": "http://127.0.0.1:7890"},
            progress=lambda _: None,
        )

        self.assertEqual(report.public_network.status, "ok")
        self.assertEqual(report.proxy_effective.status, "ok")
        mock_public.assert_called_once()
        mock_proxy_effective.assert_called_once_with("203.0.113.10")

    @patch("builtins.print")
    @patch("checker.cli.render_table", return_value="table")
    @patch("checker.cli.build_report")
    @patch("checker.cli.ensure_consent")
    def test_main_skips_consent_for_local_only_check(
        self,
        mock_consent,
        mock_build_report,
        _mock_render,
        _mock_print,
    ):
        mock_build_report.return_value = DiagnosticReport(
            local={"lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket")},
            public_network=CheckResult(status="warning", source="skipped"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
        )

        main(["--check", "lan"])

        mock_consent.assert_not_called()

    @patch("checker.cli.fetch_public_network_info")
    def test_build_report_local_only_progress_message_does_not_claim_remote_checks(self, mock_public):
        messages = []
        mock_public.side_effect = AssertionError("public lookup should not run")

        build_report(check="lan", progress=messages.append)

        joined = " ".join(messages)
        self.assertNotIn("Anthropic", joined)
        self.assertNotIn("公网", joined)

    def test_build_report_does_not_parallelize_dual_stack_fetch(self):
        submitted = []

        class FakeFuture:
            def __init__(self, value):
                self._value = value

            def result(self, timeout=None):
                return self._value

        class FakeExecutor:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def submit(self, fn, *args, **kwargs):
                submitted.append(getattr(fn, "__name__", repr(fn)))
                return FakeFuture(fn(*args, **kwargs))

        def fake_dual_stack():
            return CheckResult(status="warning", source="dual-stack", error="no ipv6")

        with patch("checker.cli.concurrent.futures.ThreadPoolExecutor", FakeExecutor):
            with patch("checker.cli.collect_lan_ip", return_value=CheckResult(status="ok", value="192.168.1.2", source="socket")):
                with patch("checker.cli.collect_ipv6", return_value=CheckResult(status="warning", value="已禁用", source="socket")):
                    with patch("checker.cli.collect_dns_servers", return_value=CheckResult(status="ok", value=["1.1.1.1"], source="scutil")):
                        with patch("checker.cli.collect_proxy_envs", return_value=CheckResult(status="ok", value={}, source="env")):
                            with patch("checker.cli.collect_cli_timezone", return_value=CheckResult(status="ok", source="env", value={"name": "Asia/Taipei", "is_iana": True, "offset_seconds": 28800})):
                                with patch("checker.cli.collect_system_proxy", return_value=CheckResult(status="ok", value={"enabled": False, "proxies": {}}, source="scutil")):
                                    with patch("checker.cli.collect_dns_pollution", return_value=CheckResult(status="ok", value={}, source="dns-pollution")):
                                        with patch("checker.cli.collect_anthropic_endpoints", return_value=CheckResult(status="ok", value={"reachable": 3, "total": 3}, source="tcp-tls")):
                                            with patch("checker.cli.fetch_public_network_info", return_value=CheckResult(status="warning", source="ipapi.co", error="skip")):
                                                with patch("checker.cli.fetch_dual_stack", new=fake_dual_stack):
                                                    build_report(check="all", progress=lambda _: None)

        self.assertNotIn("fake_dual_stack", submitted)

    @patch("checker.cli.fetch_dual_stack")
    @patch("checker.cli.fetch_public_network_info")
    def test_build_report_skips_dual_stack_when_proxy_env_present(
        self,
        mock_public,
        mock_dual_stack,
    ):
        mock_public.return_value = CheckResult(
            status="ok",
            value={"ip": "203.0.113.10", "timezone": "Asia/Taipei"},
            source="ipapi.co",
        )

        report = build_report(
            check="dual-stack",
            env={"HTTPS_PROXY": "http://127.0.0.1:7890"},
            progress=lambda _: None,
        )

        self.assertEqual(report.dual_stack.status, "warning")
        self.assertIn("proxy", report.dual_stack.error or "")
        mock_dual_stack.assert_not_called()

    def test_apply_contextual_interpretation_downgrades_loopback_dns_mismatch(self):
        report = DiagnosticReport(
            local={
                "dns_servers": CheckResult(status="ok", value=["127.0.0.1"], source="scutil"),
            },
            public_network=CheckResult(status="ok", value={"ip": "203.0.113.10"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            dns_pollution=CheckResult(
                status="error",
                source="dns-pollution",
                value={"local": ["203.0.113.1"], "remote": ["160.79.104.10"]},
                error="local DNS result disjoint from trusted DoH result",
            ),
        )

        apply_contextual_interpretation(report)

        self.assertEqual(report.dns_pollution.status, "warning")
        self.assertEqual(report.dns_pollution.details["reason"], "local_stub_mismatch")

    def test_apply_contextual_interpretation_downgrades_proxy_effective_under_tun(self):
        report = DiagnosticReport(
            local={
                "proxy_envs": CheckResult(status="ok", value={"HTTPS_PROXY": "http://127.0.0.1:7890"}, source="env"),
            },
            public_network=CheckResult(status="ok", value={"ip": "203.0.113.10"}, source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="skipped", source="comparison"),
            proxy_effective=CheckResult(
                status="error",
                source="direct",
                value={"proxied_ip": "203.0.113.10", "direct_ip": "203.0.113.10"},
                error="proxy env set but effective IP equals direct IP (203.0.113.10)",
            ),
            tun_mode=CheckResult(
                status="ok",
                source="ifconfig",
                value={"detected": True, "interfaces": ["utun0"]},
            ),
        )

        apply_contextual_interpretation(report)

        self.assertEqual(report.proxy_effective.status, "warning")
        self.assertEqual(report.proxy_effective.details["reason"], "tun_intercept")

    def test_expand_purity_pulls_in_proxy_signal_deps(self):
        selected = _expand_checks("purity")
        # new residential/native signals must be scheduled when --check purity
        for item in (
            "tun-mode",
            "default-route",
            "dns-pollution",
            "dns",
            "system-locale",
            "cf-trace",
            "public",
        ):
            self.assertIn(item, selected, f"{item} should be in purity dep closure")
