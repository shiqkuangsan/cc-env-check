import subprocess
import unittest
from unittest.mock import patch

from checker.collectors import (
    collect_anthropic_endpoints,
    collect_dns_pollution,
    collect_system_proxy,
    collect_tun_mode,
)


def _fake_runner_factory(returncode=0, stdout="", stderr=""):
    def _runner(args, capture_output=True, text=True, timeout=5):
        return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)
    return _runner


class SystemProxyTests(unittest.TestCase):
    def test_macos_enabled_https_proxy_detected(self):
        fake_stdout = """
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 0
}
""".strip()
        result = collect_system_proxy(platform_name="Darwin", runner=_fake_runner_factory(0, fake_stdout))
        self.assertEqual(result.status, "ok")
        self.assertTrue(result.value["enabled"])
        self.assertIn("HTTPS", result.value["proxies"])
        self.assertEqual(result.value["proxies"]["HTTPS"], "127.0.0.1:7890")

    def test_macos_disabled_shows_no_proxy(self):
        fake_stdout = "HTTPEnable : 0\nHTTPSEnable : 0\nSOCKSEnable : 0\n"
        result = collect_system_proxy(platform_name="Darwin", runner=_fake_runner_factory(0, fake_stdout))
        self.assertEqual(result.status, "ok")
        self.assertFalse(result.value["enabled"])

    def test_windows_enabled(self):
        result = collect_system_proxy(
            platform_name="Windows",
            runner=_fake_runner_factory(0, "1\n127.0.0.1:8080\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertTrue(result.value["enabled"])
        self.assertEqual(result.value["proxies"]["HTTP"], "127.0.0.1:8080")

    def test_linux_returns_warning(self):
        result = collect_system_proxy(platform_name="Linux", runner=_fake_runner_factory())
        self.assertEqual(result.status, "warning")
        self.assertFalse(result.value["enabled"])


class DNSPollutionTests(unittest.TestCase):
    def test_local_and_remote_match(self):
        def fake_resolver(name, record_type, timeout=5):
            if record_type == "A":
                return ["160.79.104.10"]
            return []

        with patch("checker.collectors.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("160.79.104.10", 443))]):
            result = collect_dns_pollution("api.anthropic.com", doh_resolver=fake_resolver)
        self.assertEqual(result.status, "ok")

    def test_local_remote_disjoint_flags_pollution(self):
        def fake_resolver(name, record_type, timeout=5):
            if record_type == "A":
                return ["8.8.8.8"]
            return []

        with patch("checker.collectors.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            result = collect_dns_pollution("api.anthropic.com", doh_resolver=fake_resolver)
        self.assertEqual(result.status, "error")

    def test_remote_failure_is_warning(self):
        def fake_resolver(name, record_type, timeout=5):
            raise RuntimeError("doh down")

        with patch("checker.collectors.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("1.2.3.4", 443))]):
            result = collect_dns_pollution("api.anthropic.com", doh_resolver=fake_resolver)
        self.assertEqual(result.status, "warning")


class AnthropicEndpointTests(unittest.TestCase):
    def test_all_reachable_yields_ok(self):
        def fake_probe(host, port, timeout):
            return {"host": host, "port": port, "reachable": True, "tcp_ms": 10, "tls_ms": 20, "http_status": 200}

        result = collect_anthropic_endpoints(probe=fake_probe)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["reachable"], 3)

    def test_all_unreachable_yields_error(self):
        def fake_probe(host, port, timeout):
            return {"host": host, "port": port, "reachable": False, "error": "timeout"}

        result = collect_anthropic_endpoints(probe=fake_probe)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.value["reachable"], 0)

    def test_partial_reachable_yields_warning(self):
        calls = {"n": 0}

        def fake_probe(host, port, timeout):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"host": host, "port": port, "reachable": True, "tcp_ms": 10, "tls_ms": 20, "http_status": 200}
            return {"host": host, "port": port, "reachable": False, "error": "rst"}

        result = collect_anthropic_endpoints(probe=fake_probe)
        self.assertEqual(result.status, "warning")


class TunModeTests(unittest.TestCase):
    def test_macos_utun_detected(self):
        result = collect_tun_mode(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "lo0 gif0 stf0 anpi0 en0 en1 utun0 utun1\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertTrue(result.value["detected"])
        self.assertEqual(result.value["interfaces"], ["utun0", "utun1"])

    def test_macos_no_utun_detected(self):
        result = collect_tun_mode(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "lo0 en0 en1 awdl0\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertFalse(result.value["detected"])
