import subprocess
import unittest
from unittest.mock import patch

from checker.collectors import (
    collect_anthropic_endpoints,
    collect_default_route,
    collect_dns_pollution,
    collect_gateway_mac,
    collect_system_locale,
    collect_system_proxy,
    collect_tun_mode,
)
from checker.models import CheckResult
from checker.oui import lookup_oui


def _fake_runner_factory(returncode=0, stdout="", stderr=""):
    def _runner(args, capture_output=True, text=True, timeout=5):
        return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)
    return _runner


def _dispatching_runner(dispatch_table):
    """Returns a runner that picks stdout based on a predicate over args."""
    def _runner(args, capture_output=True, text=True, timeout=5):
        argv = list(args)
        for predicate, (rc, out, err) in dispatch_table:
            if predicate(argv):
                return subprocess.CompletedProcess(argv, rc, stdout=out, stderr=err)
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="unmatched")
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
    def test_macos_utun_intercepting_when_default_route_is_utun(self):
        dr = CheckResult(
            status="ok",
            source="route",
            value={"interface": "utun5", "gateway": "198.18.0.1", "family": "inet"},
        )
        result = collect_tun_mode(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "lo0 gif0 stf0 anpi0 en0 en1 utun0 utun1 utun5\n"),
            default_route=dr,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mode"], "intercepting")
        self.assertTrue(result.value["detected"])
        self.assertEqual(result.value["route_interface"], "utun5")
        self.assertIn("utun5", result.value["interfaces"])

    def test_macos_utun_idle_when_default_route_is_ethernet(self):
        dr = CheckResult(
            status="ok",
            source="route",
            value={"interface": "en0", "gateway": "192.168.1.1", "family": "inet"},
        )
        result = collect_tun_mode(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "lo0 en0 en1 utun0 utun1\n"),
            default_route=dr,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mode"], "idle")
        self.assertFalse(result.value["detected"])
        self.assertEqual(result.value["interfaces"], ["utun0", "utun1"])

    def test_macos_no_tun_when_no_utun(self):
        result = collect_tun_mode(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "lo0 en0 en1 awdl0\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mode"], "none")
        self.assertFalse(result.value["detected"])

    def test_linux_wg_intercepting(self):
        dr = CheckResult(
            status="ok",
            source="ip-route",
            value={"interface": "wg0", "gateway": "10.0.0.1", "family": "inet"},
        )
        ip_link_stdout = (
            "1: lo: <LOOPBACK,UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
            "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
            "5: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n"
            "6: tun0: <POINTOPOINT,MULTICAST,UP> mtu 1500\n"
        )
        result = collect_tun_mode(
            platform_name="Linux",
            runner=_fake_runner_factory(0, ip_link_stdout),
            default_route=dr,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mode"], "intercepting")
        self.assertIn("wg0", result.value["interfaces"])
        self.assertIn("tun0", result.value["interfaces"])


class DefaultRouteTests(unittest.TestCase):
    MACOS_ROUTE_STDOUT = (
        "   route to: default\n"
        "destination: default\n"
        "       mask: default\n"
        "    gateway: 192.168.1.1\n"
        "  interface: en0\n"
        "      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n"
    )

    def test_macos_parses_interface_and_gateway(self):
        result = collect_default_route(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, self.MACOS_ROUTE_STDOUT),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "en0")
        self.assertEqual(result.value["gateway"], "192.168.1.1")

    def test_macos_tun_intercept_gateway(self):
        stdout = (
            "   route to: default\n"
            "    gateway: 198.18.0.1\n"
            "  interface: utun5\n"
        )
        result = collect_default_route(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, stdout),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "utun5")

    def test_linux_parses_ip_route_output(self):
        stdout = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
        result = collect_default_route(
            platform_name="Linux",
            runner=_fake_runner_factory(0, stdout),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "wlan0")
        self.assertEqual(result.value["gateway"], "192.168.1.1")

    def test_linux_no_default_route_returns_warning(self):
        result = collect_default_route(
            platform_name="Linux",
            runner=_fake_runner_factory(0, "\n"),
        )
        self.assertEqual(result.status, "warning")

    def test_windows_parses_pipe_delimited_output(self):
        result = collect_default_route(
            platform_name="Windows",
            runner=_fake_runner_factory(0, "Ethernet|192.168.0.1\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "Ethernet")
        self.assertEqual(result.value["gateway"], "192.168.0.1")

    def test_unknown_platform_returns_warning(self):
        result = collect_default_route(platform_name="FreeBSD")
        self.assertEqual(result.status, "warning")

    def test_macos_includes_mtu_from_ifconfig(self):
        route_stdout = (
            "   route to: default\n"
            "    gateway: 192.168.1.1\n"
            "  interface: en0\n"
        )
        ifconfig_stdout = (
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tether aa:bb:cc:dd:ee:ff\n"
        )
        runner = _dispatching_runner([
            (lambda argv: argv[:3] == ["route", "-n", "get"],
             (0, route_stdout, "")),
            (lambda argv: argv[0] == "ifconfig",
             (0, ifconfig_stdout, "")),
        ])
        result = collect_default_route(platform_name="Darwin", runner=runner)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "en0")
        self.assertEqual(result.value["mtu"], 1500)

    def test_linux_includes_mtu_from_ip_link(self):
        route_stdout = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
        link_stdout = (
            "3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1420 qdisc mq state UP\n"
        )
        runner = _dispatching_runner([
            (lambda argv: argv[:4] == ["ip", "-o", "-4", "route"],
             (0, route_stdout, "")),
            (lambda argv: argv[:4] == ["ip", "-o", "link", "show"],
             (0, link_stdout, "")),
        ])
        result = collect_default_route(platform_name="Linux", runner=runner)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mtu"], 1420)

    def test_linux_multiple_defaults_picks_lowest_metric(self):
        # Reviewer finding #2 (Codex): with multiple default routes the
        # previously implemented "lines[0]" picked whatever ordering the
        # kernel returned rather than the lowest-metric (preferred) route.
        route_stdout = (
            "default via 10.0.0.1 dev wg0 metric 600\n"
            "default via 192.168.1.1 dev en0 proto dhcp metric 100\n"
            "default dev tun0 scope link metric 50\n"
        )
        link_stdout = (
            "5: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1380 qdisc noqueue state UNKNOWN\n"
        )
        runner = _dispatching_runner([
            (lambda argv: argv[:4] == ["ip", "-o", "-4", "route"],
             (0, route_stdout, "")),
            (lambda argv: argv[:4] == ["ip", "-o", "link", "show"],
             (0, link_stdout, "")),
        ])
        result = collect_default_route(platform_name="Linux", runner=runner)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "tun0")
        self.assertEqual(result.value["gateway"], "")
        self.assertEqual(result.value["mtu"], 1380)

    def test_linux_missing_metric_token_treated_as_zero(self):
        # Route without explicit metric gets kernel default 0 — should beat
        # a route that has metric 100.
        route_stdout = (
            "default via 192.168.1.1 dev en0\n"
            "default via 10.0.0.1 dev wg0 metric 100\n"
        )
        link_stdout = (
            "2: en0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP\n"
        )
        runner = _dispatching_runner([
            (lambda argv: argv[:4] == ["ip", "-o", "-4", "route"],
             (0, route_stdout, "")),
            (lambda argv: argv[:4] == ["ip", "-o", "link", "show"],
             (0, link_stdout, "")),
        ])
        result = collect_default_route(platform_name="Linux", runner=runner)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["interface"], "en0")
        self.assertEqual(result.value["gateway"], "192.168.1.1")


class OUILookupTests(unittest.TestCase):
    def test_lookup_home_router_prefix(self):
        result = lookup_oui("A4:2B:B0:11:22:33")
        self.assertIsNotNone(result)
        self.assertEqual(result["category"], "home-router")
        self.assertIn("TP-Link", result["vendor"])

    def test_lookup_vm_prefix(self):
        result = lookup_oui("00:50:56:aa:bb:cc")
        self.assertIsNotNone(result)
        self.assertEqual(result["category"], "virtual-machine")

    def test_lookup_dash_delimiter(self):
        result = lookup_oui("08-00-27-aa-bb-cc")
        self.assertIsNotNone(result)
        self.assertEqual(result["category"], "virtual-machine")

    def test_lookup_unknown_returns_none(self):
        result = lookup_oui("DE:AD:BE:EF:12:34")
        self.assertIsNone(result)

    def test_lookup_empty_returns_none(self):
        self.assertIsNone(lookup_oui(""))
        self.assertIsNone(lookup_oui("not-a-mac"))

    def test_no_duplicate_prefixes_in_table(self):
        # Reviewer finding #5: duplicate dict keys let the later entry silently
        # override the earlier one (00:25:9E was classified as both
        # home-router and carrier).  Guard against regressions by re-parsing
        # the module source and counting prefix occurrences.
        from pathlib import Path
        import re

        src = Path(__file__).resolve().parent.parent / "checker" / "oui.py"
        prefixes = re.findall(r'"([0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2})":', src.read_text())
        seen = set()
        dups = []
        for prefix in prefixes:
            if prefix in seen:
                dups.append(prefix)
            seen.add(prefix)
        self.assertEqual(dups, [], f"duplicate OUI prefixes: {dups}")

    def test_huawei_00_25_9e_classified_as_home_router(self):
        result = lookup_oui("00:25:9E:aa:bb:cc")
        self.assertIsNotNone(result)
        self.assertEqual(result["category"], "home-router")


class GatewayMacTests(unittest.TestCase):
    def test_macos_parses_arp_output_and_classifies(self):
        dr = CheckResult(
            status="ok",
            source="route",
            value={"interface": "en0", "gateway": "192.168.1.1", "family": "inet"},
        )
        arp_stdout = "? (192.168.1.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]\n"
        result = collect_gateway_mac(
            default_route=dr,
            platform_name="Darwin",
            runner=_fake_runner_factory(0, arp_stdout),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mac"], "A4:2B:B0:11:22:33")
        self.assertEqual(result.value["category"], "home-router")
        self.assertIn("TP-Link", result.value["vendor"])

    def test_linux_parses_ip_neigh_output(self):
        dr = CheckResult(
            status="ok",
            source="ip-route",
            value={"interface": "wlan0", "gateway": "192.168.1.1", "family": "inet"},
        )
        neigh_stdout = "192.168.1.1 dev wlan0 lladdr 00:50:56:aa:bb:cc REACHABLE\n"
        result = collect_gateway_mac(
            default_route=dr,
            platform_name="Linux",
            runner=_fake_runner_factory(0, neigh_stdout),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mac"], "00:50:56:AA:BB:CC")
        self.assertEqual(result.value["category"], "virtual-machine")

    def test_missing_gateway_returns_warning(self):
        result = collect_gateway_mac(default_route=None, platform_name="Darwin")
        self.assertEqual(result.status, "warning")

    def test_arp_empty_returns_warning(self):
        dr = CheckResult(
            status="ok",
            source="route",
            value={"interface": "en0", "gateway": "192.168.1.1", "family": "inet"},
        )
        result = collect_gateway_mac(
            default_route=dr,
            platform_name="Darwin",
            runner=_fake_runner_factory(0, "? (192.168.1.1) at (incomplete) on en0\n"),
        )
        self.assertEqual(result.status, "warning")

    def test_windows_parses_dashed_mac(self):
        dr = CheckResult(
            status="ok",
            source="powershell",
            value={"interface": "Ethernet", "gateway": "192.168.0.1", "family": "inet"},
        )
        result = collect_gateway_mac(
            default_route=dr,
            platform_name="Windows",
            runner=_fake_runner_factory(0, "A4-2B-B0-11-22-33\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["mac"], "A4:2B:B0:11:22:33")


class SystemLocaleTests(unittest.TestCase):
    MACOS_DEFAULTS_STDOUT = (
        "(\n"
        '    "zh-Hans-CN",\n'
        '    "en-US"\n'
        ")\n"
    )

    def test_macos_parses_apple_languages(self):
        result = collect_system_locale(
            platform_name="Darwin",
            runner=_fake_runner_factory(0, self.MACOS_DEFAULTS_STDOUT),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["primary"], "zh-Hans-CN")
        self.assertEqual(result.value["language"], "zh")
        self.assertEqual(result.value["region"], "CN")

    def test_linux_reads_env_lang(self):
        result = collect_system_locale(
            platform_name="Linux",
            env={"LANG": "zh_CN.UTF-8"},
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["language"], "zh")
        self.assertEqual(result.value["region"], "CN")

    def test_linux_skips_posix_locale(self):
        result = collect_system_locale(
            platform_name="Linux",
            env={"LANG": "C"},
        )
        self.assertEqual(result.status, "warning")

    def test_windows_parses_get_culture(self):
        result = collect_system_locale(
            platform_name="Windows",
            runner=_fake_runner_factory(0, "en-US\n"),
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value["language"], "en")
        self.assertEqual(result.value["region"], "US")

    def test_unknown_platform_returns_warning(self):
        result = collect_system_locale(platform_name="FreeBSD")
        self.assertEqual(result.status, "warning")
