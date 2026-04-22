from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import ipaddress
import os
import pathlib
import platform
import subprocess
import sys

from . import analyzer
from .collectors import (
    collect_anthropic_endpoints,
    collect_cli_timezone,
    collect_default_route,
    collect_dns_pollution,
    collect_dns_servers,
    collect_gateway_mac,
    collect_ipv6,
    collect_lan_ip,
    collect_proxy_envs,
    collect_system_locale,
    collect_system_proxy,
    collect_tun_mode,
    compare_timezones,
    timezone_offset_from_name,
)
from .models import CheckResult, DiagnosticReport
from .providers import (
    URLJSONClient,
    classify_special_range,
    fetch_asn_type,
    fetch_cloudflare_trace,
    fetch_dual_stack,
    fetch_network_info,
    fetch_proxy_effective,
    fetch_proxycheck_risk,
    fetch_public_network_info,
    fetch_rir,
    fetch_routing_status,
    fetch_rpki_status,
    fetch_spamhaus_drop,
    fetch_stopforumspam,
)
from .renderers import build_json_payload, render_json, render_markdown, render_table
from . import compare as compare_module
from . import history as history_module

CHECK_ITEMS = {
    "all",
    "lan",
    "ipv6",
    "dns",
    "dns-pollution",
    "proxy",
    "system-proxy",
    "default-route",
    "tun-mode",
    "gateway-mac",
    "system-locale",
    "public",
    "anthropic",
    "reputation",
    "timezone",
    "dual-stack",
    "proxy-effective",
    "cf-trace",
    "asn-type",
    "spamhaus",
    "special-range",
    "network-info",
    "rir",
    "routing-status",
    "rpki",
    "purity",
}

CHECK_DEPENDENCIES = {
    "reputation": {"public"},
    "timezone": {"public"},
    "tun-mode": {"default-route"},
    "gateway-mac": {"default-route"},
    "proxy-effective": {"public", "proxy", "system-proxy", "tun-mode", "default-route"},
    "asn-type": {"public"},
    "spamhaus": {"public"},
    "special-range": {"public"},
    "network-info": {"public"},
    "rir": {"public"},
    "routing-status": {"public", "network-info"},
    "rpki": {"public", "network-info"},
    "purity": {
        "public",
        "reputation",
        "cf-trace",
        "asn-type",
        "spamhaus",
        "special-range",
        "network-info",
        "rir",
        "routing-status",
        "rpki",
        "dns",
        "dns-pollution",
        "default-route",
        "tun-mode",
        "system-locale",
    },
}

EXTERNAL_CHECK_ITEMS = {
    "public",
    "reputation",
    "dns-pollution",
    "anthropic",
    "dual-stack",
    "proxy-effective",
    "cf-trace",
    "asn-type",
    "spamhaus",
    "special-range",
    "network-info",
    "rir",
    "routing-status",
    "rpki",
    "purity",
}

CHECK_LABELS = {
    "lan": "局域网 IP",
    "ipv6": "IPv6",
    "dns": "DNS",
    "proxy": "环境变量代理",
    "system-proxy": "系统代理",
    "default-route": "默认路由",
    "tun-mode": "TUN 模式",
    "gateway-mac": "网关 MAC",
    "system-locale": "系统语言",
    "public": "公网",
    "reputation": "IP 风险",
    "timezone": "时区",
    "dns-pollution": "DNS 污染",
    "anthropic": "Anthropic 端点",
    "dual-stack": "双栈",
    "proxy-effective": "代理生效",
    "cf-trace": "Cloudflare 视角",
    "asn-type": "ASN 类型",
    "spamhaus": "Spamhaus DROP",
    "special-range": "地址属性",
    "network-info": "前缀 / ASN",
    "rir": "RIR",
    "routing-status": "路由状态",
    "rpki": "RPKI",
    "purity": "出口纯度",
}


def _expand_checks(check: str) -> set[str]:
    if check == "all":
        return set(CHECK_ITEMS)
    selected = {check}
    changed = True
    while changed:
        before = set(selected)
        for item in tuple(before):
            selected.update(CHECK_DEPENDENCIES.get(item, set()))
        changed = selected != before
    return selected


def _needs_consent(selected_checks: set[str]) -> bool:
    return bool(selected_checks & EXTERNAL_CHECK_ITEMS)


def _progress_message(selected_checks: set[str]) -> str | None:
    ordered = [
        "lan",
        "ipv6",
        "dns",
        "proxy",
        "system-proxy",
        "default-route",
        "tun-mode",
        "gateway-mac",
        "system-locale",
        "public",
        "reputation",
        "timezone",
        "dns-pollution",
        "anthropic",
        "dual-stack",
        "proxy-effective",
        "cf-trace",
        "asn-type",
        "spamhaus",
        "special-range",
        "network-info",
        "rir",
        "routing-status",
        "rpki",
    ]
    labels = [CHECK_LABELS[item] for item in ordered if item in selected_checks]
    if not labels:
        return None
    return "执行检查: " + " / ".join(labels)


def _consent_path() -> pathlib.Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return pathlib.Path(base) / "cc-env-check" / "consent"


def ensure_consent(assume_yes: bool = False, stream=sys.stderr) -> None:
    marker = _consent_path()
    if assume_yes or marker.exists():
        return
    stream.write(
        "首次运行提示：工具将向以下第三方服务发送查询（含出口 IP）：\n"
        "  - ipapi.co / ipwho.is        （公网 IP 归属地 / ASN 类型）\n"
        "  - proxycheck.io              （风险评分）\n"
        "  - stopforumspam.org          （滥用记录）\n"
        "  - 1.1.1.1 / 8.8.8.8 (DoH)   （DNS 污染检测）\n"
        "  - cloudflare.com/cdn-cgi/trace （Cloudflare 视角出口信息）\n"
        "  - spamhaus.org/drop            （高危网段 DROP 列表，本地缓存 24h）\n"
        "  - stat.ripe.net                （前缀 / ASN / RIR / 路由 / RPKI）\n"
        "后续不再提示。使用 --yes 跳过。\n\n"
    )
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("ok\n", encoding="utf-8")
    except Exception:
        pass


def _progress(stream, msg: str, enabled: bool) -> None:
    if not enabled:
        return
    if stream.isatty():
        stream.write(f"\r\033[2K  {msg}")
        stream.flush()
    else:
        stream.write(f"{msg}\n")


def _progress_done(stream, enabled: bool) -> None:
    if enabled and stream.isatty():
        stream.write("\r\033[2K")
        stream.flush()


def _is_loopback_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _has_proxy_env(env: dict[str, str]) -> bool:
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        if env.get(key):
            return True
    return False


def apply_contextual_interpretation(report: DiagnosticReport) -> None:
    dns_result = report.local.get("dns_servers") if report.local else None
    dns_pollution = report.dns_pollution
    if (
        dns_result
        and dns_result.status == "ok"
        and isinstance(dns_result.value, list)
        and dns_pollution
        and dns_pollution.status == "error"
        and any(_is_loopback_ip(server) for server in dns_result.value)
    ):
        details = dict(dns_pollution.details)
        details["reason"] = "local_stub_mismatch"
        report.dns_pollution = CheckResult(
            status="warning",
            source=dns_pollution.source,
            value=dns_pollution.value,
            error="local stub resolver differs from DoH result",
            details=details,
        )

    proxy_effective = report.proxy_effective
    tun_mode = report.tun_mode
    if (
        proxy_effective
        and proxy_effective.status == "error"
        and tun_mode
        and tun_mode.status == "ok"
        and isinstance(tun_mode.value, dict)
        and tun_mode.value.get("detected")
    ):
        details = dict(proxy_effective.details)
        details["reason"] = "tun_intercept"
        interfaces = tun_mode.value.get("interfaces") or []
        if interfaces:
            details["interfaces"] = interfaces
        report.proxy_effective = CheckResult(
            status="warning",
            source=proxy_effective.source,
            value=proxy_effective.value,
            error="direct probe was likely intercepted by TUN",
            details=details,
        )


def build_report(
    http_client=None,
    env=None,
    runner=None,
    platform_name=None,
    check: str = "all",
    target: str | None = None,
    timeout: int = 6,
    progress=None,
    probe_samples: int = 1,
) -> DiagnosticReport:
    env = dict(os.environ if env is None else env)
    runner = runner or subprocess.run
    platform_name = platform_name or platform.system()
    http_client = http_client or URLJSONClient()
    progress = progress or (lambda msg: None)
    selected_checks = _expand_checks(check)

    local: dict[str, CheckResult] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {}
        if "lan" in selected_checks:
            futures["lan_ip"] = pool.submit(
                collect_lan_ip, platform_name=platform_name, runner=runner
            )
        if "ipv6" in selected_checks:
            futures["ipv6"] = pool.submit(collect_ipv6)
        if "dns" in selected_checks:
            futures["dns_servers"] = pool.submit(
                collect_dns_servers, platform_name=platform_name, runner=runner
            )
        if "proxy" in selected_checks:
            futures["proxy_envs"] = pool.submit(collect_proxy_envs, env)

        cli_tz_future = pool.submit(
            collect_cli_timezone, env=env, platform_name=platform_name, runner=runner
        ) if "timezone" in selected_checks else None

        system_locale_future = pool.submit(
            collect_system_locale, platform_name=platform_name, runner=runner, env=env
        ) if "system-locale" in selected_checks else None

        system_proxy_future = pool.submit(
            collect_system_proxy, platform_name=platform_name, runner=runner
        ) if "system-proxy" in selected_checks else None
        default_route_future = pool.submit(
            collect_default_route, platform_name=platform_name, runner=runner
        ) if "default-route" in selected_checks else None

        def _tun_mode_task():
            dr = default_route_future.result() if default_route_future else None
            return collect_tun_mode(
                platform_name=platform_name, runner=runner, default_route=dr
            )

        tun_mode_future = pool.submit(_tun_mode_task) if "tun-mode" in selected_checks else None

        def _gateway_mac_task():
            dr = default_route_future.result() if default_route_future else None
            return collect_gateway_mac(
                default_route=dr, platform_name=platform_name, runner=runner
            )

        gateway_mac_future = pool.submit(_gateway_mac_task) if "gateway-mac" in selected_checks else None

        dns_pollution_future = pool.submit(
            collect_dns_pollution, "api.anthropic.com", timeout
        ) if "dns-pollution" in selected_checks else None

        anthropic_hosts = (
            "api.anthropic.com",
            "claude.ai",
            "console.anthropic.com",
        )
        if target:
            extras = tuple(
                h.strip() for h in target.split(",") if h.strip()
            )
            anthropic_hosts = anthropic_hosts + extras
        anthropic_future = pool.submit(
            collect_anthropic_endpoints,
            hosts=anthropic_hosts,
            timeout=timeout,
            samples=probe_samples,
        ) if "anthropic" in selected_checks else None

        public_future = pool.submit(
            fetch_public_network_info, session=http_client
        ) if "public" in selected_checks else None

        cf_trace_future = pool.submit(
            fetch_cloudflare_trace, timeout=timeout
        ) if "cf-trace" in selected_checks else None

        message = _progress_message(
            selected_checks
            - {
                "dual-stack",
                "reputation",
                "proxy-effective",
                "asn-type",
                "spamhaus",
                "special-range",
                "network-info",
                "rir",
                "routing-status",
                "rpki",
            }
        )
        if message:
            progress(message)
        for name, fut in futures.items():
            try:
                local[name] = fut.result(timeout=timeout + 2)
            except Exception as exc:
                local[name] = CheckResult(status="error", source=name, error=str(exc))

        def _resolve(fut):
            if fut is None:
                return None
            try:
                return fut.result(timeout=timeout + 6)
            except Exception as exc:
                return CheckResult(status="error", source="future", error=str(exc))

        cli_timezone = _resolve(cli_tz_future)
        system_locale = _resolve(system_locale_future)
        system_proxy = _resolve(system_proxy_future)
        default_route = _resolve(default_route_future)
        tun_mode = _resolve(tun_mode_future)
        gateway_mac = _resolve(gateway_mac_future)
        dns_pollution = _resolve(dns_pollution_future)
        anthropic = _resolve(anthropic_future)
        public_network = _resolve(public_future)
        cf_trace = _resolve(cf_trace_future)

    dual_stack = None
    if "dual-stack" in selected_checks:
        progress("执行检查: 双栈")
        if _has_proxy_env(env):
            dual_stack = CheckResult(
                status="warning",
                source="dual-stack",
                error="dual-stack skipped because proxy-configured env makes family-specific egress ambiguous",
            )
        else:
            try:
                dual_stack = fetch_dual_stack()
            except Exception as exc:
                dual_stack = CheckResult(status="error", source="dual-stack", error=str(exc))

    reputation: dict[str, CheckResult] = {}
    warnings: list[str] = []
    timezone = CheckResult(status="warning", source="comparison", value="skipped")
    proxy_effective: CheckResult | None = None
    asn_type: CheckResult | None = None
    spamhaus_drop: CheckResult | None = None
    special_range: CheckResult | None = None
    network_info: CheckResult | None = None
    rir: CheckResult | None = None
    routing_status: CheckResult | None = None
    rpki: CheckResult | None = None

    if public_network is not None:
        if public_network.status == "ok":
            public_ip = public_network.value.get("ip", "")
            public_network.value["source"] = public_network.source
            if "special-range" in selected_checks:
                special_range = classify_special_range(public_ip)
            if "reputation" in selected_checks:
                progress("执行检查: IP 风险")
                if public_ip:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as rep_pool:
                        risk_fut = rep_pool.submit(fetch_proxycheck_risk, public_ip, session=http_client)
                        abuse_fut = rep_pool.submit(fetch_stopforumspam, public_ip, session=http_client)
                        reputation["risk"] = risk_fut.result()
                        reputation["abuse"] = abuse_fut.result()
                else:
                    reputation["risk"] = CheckResult(
                        status="warning",
                        source="internal",
                        error="public IP missing from provider payload",
                    )
                    reputation["abuse"] = CheckResult(
                        status="warning",
                        source="internal",
                        error="public IP missing from provider payload",
                    )
                    warnings.append("public network payload did not include an IP address")

            if cli_timezone and "timezone" in selected_checks:
                cli_value = cli_timezone.value or {}
                cli_offset = dt.timedelta(seconds=int(cli_value.get("offset_seconds", 0)))
                timezone = compare_timezones(
                    cli_tz_name=cli_value.get("name", "Unknown"),
                    cli_offset=cli_offset,
                    cli_is_iana=bool(cli_value.get("is_iana")),
                    public_tz_name=public_network.value.get("timezone"),
                    public_offset=timezone_offset_from_name(public_network.value.get("timezone")),
                )

            proxy_envs_value = (local.get("proxy_envs") or CheckResult(status="ok", value={})).value or {}
            system_proxy_enabled = (
                system_proxy is not None
                and system_proxy.status == "ok"
                and isinstance(system_proxy.value, dict)
                and system_proxy.value.get("enabled")
            )
            if "proxy-effective" in selected_checks:
                if proxy_envs_value or system_proxy_enabled:
                    progress("执行检查: 代理生效")
                    proxy_effective = fetch_proxy_effective(public_ip)
                else:
                    proxy_effective = CheckResult(
                        status="warning",
                        source="direct",
                        value={"proxied_ip": public_ip or "", "direct_ip": ""},
                        error="no proxy configuration detected",
                    )

            if "asn-type" in selected_checks or "spamhaus" in selected_checks:
                labels = []
                if "asn-type" in selected_checks:
                    labels.append("ASN 类型")
                if "spamhaus" in selected_checks:
                    labels.append("Spamhaus DROP")
                if labels:
                    progress("执行检查: " + " / ".join(labels))
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as purity_pool:
                    asn_fut = (
                        purity_pool.submit(fetch_asn_type, public_ip, session=http_client)
                        if "asn-type" in selected_checks
                        else None
                    )
                    spamhaus_fut = (
                        purity_pool.submit(fetch_spamhaus_drop, public_ip)
                        if "spamhaus" in selected_checks
                        else None
                    )
                    if asn_fut is not None:
                        try:
                            asn_type = asn_fut.result(timeout=timeout + 6)
                        except Exception as exc:  # noqa: BLE001
                            asn_type = CheckResult(
                                status="warning", source="ipwho.is", error=str(exc)
                            )
                    if spamhaus_fut is not None:
                        try:
                            spamhaus_drop = spamhaus_fut.result(timeout=30)
                        except Exception as exc:  # noqa: BLE001
                            spamhaus_drop = CheckResult(
                                status="warning", source="spamhaus", error=str(exc)
                            )

            if (
                "network-info" in selected_checks
                or "rir" in selected_checks
                or "routing-status" in selected_checks
                or "rpki" in selected_checks
            ):
                labels = []
                if "network-info" in selected_checks:
                    labels.append("前缀 / ASN")
                if "rir" in selected_checks:
                    labels.append("RIR")
                if "routing-status" in selected_checks:
                    labels.append("路由状态")
                if "rpki" in selected_checks:
                    labels.append("RPKI")
                if labels:
                    progress("执行检查: " + " / ".join(labels))

                if "network-info" in selected_checks or "routing-status" in selected_checks or "rpki" in selected_checks:
                    network_info = fetch_network_info(public_ip, session=http_client)
                if "rir" in selected_checks:
                    rir_resource = public_ip
                    if network_info and network_info.status == "ok" and isinstance(network_info.value, dict):
                        rir_resource = network_info.value.get("prefix") or public_ip
                    rir = fetch_rir(rir_resource, session=http_client)
                if "routing-status" in selected_checks:
                    route_resource = public_ip
                    if network_info and network_info.status == "ok" and isinstance(network_info.value, dict):
                        route_resource = network_info.value.get("prefix") or public_ip
                    routing_status = fetch_routing_status(route_resource, session=http_client)
                if "rpki" in selected_checks:
                    if network_info and network_info.status == "ok" and isinstance(network_info.value, dict):
                        asns = network_info.value.get("asns") or []
                        prefix = network_info.value.get("prefix") or ""
                        first_asn = str(asns[0]) if asns else ""
                        rpki = fetch_rpki_status(first_asn, prefix, session=http_client)
                    else:
                        rpki = CheckResult(
                            status="warning",
                            source="RIPEstat",
                            error="missing network-info prefix/asn for RPKI lookup",
                        )
        else:
            if "reputation" in selected_checks:
                reputation["risk"] = CheckResult(
                    status="warning",
                    source="internal",
                    error="skipped because public network lookup failed",
                )
                reputation["abuse"] = CheckResult(
                    status="warning",
                    source="internal",
                    error="skipped because public network lookup failed",
                )
            timezone = CheckResult(
                status="warning",
                source="comparison",
                value="public_timezone_unavailable",
                error="public network lookup failed",
            )
            warnings.append("public network lookup failed")

    for section, result in {**local, **reputation, "timezone": timezone}.items():
        if result and result.status == "error":
            warnings.append(f"{section} check failed")

    report = DiagnosticReport(
        local=local,
        public_network=public_network or CheckResult(status="warning", source="skipped", value={}),
        reputation=reputation,
        timezone=timezone,
        warnings=warnings,
        cli_timezone=cli_timezone,
        metadata={
            "platform": platform_name,
            "python": platform.python_version(),
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "check": check,
            "selected_checks": sorted(selected_checks),
        },
        system_proxy=system_proxy,
        system_locale=system_locale,
        tun_mode=tun_mode,
        default_route=default_route,
        gateway_mac=gateway_mac,
        dns_pollution=dns_pollution,
        anthropic=anthropic,
        dual_stack=dual_stack,
        proxy_effective=proxy_effective,
        cf_trace=cf_trace,
        asn_type=asn_type,
        spamhaus_drop=spamhaus_drop,
        special_range=special_range,
        network_info=network_info,
        rir=rir,
        routing_status=routing_status,
        rpki=rpki,
    )

    apply_contextual_interpretation(report)
    findings, summary = analyzer.analyze(report)
    purity_verdict, purity_confidence = analyzer.compute_purity(report, findings)
    report.findings = findings
    report.summary = summary
    report.purity_verdict = purity_verdict
    report.purity_confidence = purity_confidence
    report.dimension_status = analyzer.compute_dimension_status(report, findings)
    return report


def calculate_exit_code(report: DiagnosticReport) -> int:
    if report.anthropic is not None and report.anthropic.status == "error":
        return 1
    if report.public_network.status == "error":
        return 1
    for finding in report.findings or []:
        if finding.severity == "critical":
            return 1
    return 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Claude environment reliability checker")
    parser.add_argument("--json", action="store_true", dest="as_json", help="output JSON instead of table")
    parser.add_argument("--verbose", action="store_true", help="show provider and collector errors")
    parser.add_argument(
        "--check",
        default="all",
        help=f"run a specific check (choices: {', '.join(sorted(CHECK_ITEMS))})",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="additional hosts (comma-separated) appended to Anthropic endpoint probe",
    )
    parser.add_argument("--timeout", type=int, default=6, help="per-request HTTP timeout in seconds")
    parser.add_argument(
        "--probe-samples",
        type=int,
        default=1,
        help="repeat Anthropic endpoint probe N times (default 1); reports min/median/max when N>1",
    )
    parser.add_argument("--yes", action="store_true", help="skip first-run consent prompt")
    parser.add_argument(
        "--output",
        choices=("table", "json", "markdown"),
        default=None,
        help="output format; overrides --json when both set",
    )
    parser.add_argument(
        "--watch",
        type=int,
        default=0,
        metavar="SECONDS",
        help="refresh the table output every N seconds; disabled for json/markdown",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("A.json", "B.json"),
        default=None,
        help="compare two JSON reports and exit",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="append this run to the local history log (jsonl)",
    )
    parser.add_argument(
        "--history-show",
        type=int,
        default=0,
        metavar="N",
        help="print the last N history entries and exit",
    )
    parser.add_argument(
        "--lang",
        choices=("zh", "en"),
        default="zh",
        help="output language for table/markdown labels (zh default; findings remain zh)",
    )
    args = parser.parse_args(argv)
    if args.check not in CHECK_ITEMS:
        parser.error(f"--check must be one of: {', '.join(sorted(CHECK_ITEMS))}")
    return args


def _resolve_output(args) -> str:
    if args.output is not None:
        return args.output
    return "json" if args.as_json else "table"


def _render_for(report: DiagnosticReport, output: str, verbose: bool, lang: str = "zh") -> str:
    if output == "json":
        return render_json(report)
    if output == "markdown":
        return render_markdown(report, lang=lang)
    return render_table(report, verbose=verbose, lang=lang)


def main(argv=None) -> int:
    args = parse_args(argv)

    if args.compare:
        print(compare_module.compare_files(args.compare[0], args.compare[1]), end="")
        return 0

    if args.history_show > 0:
        entries = history_module.load_entries(limit=args.history_show)
        print(history_module.render_history(entries), end="")
        return 0

    output = _resolve_output(args)
    watch_interval = args.watch if args.watch and args.watch > 0 else 0
    if watch_interval and output != "table":
        print("--watch 仅对 table 输出生效", file=sys.stderr)
        return 2

    selected_checks = _expand_checks(args.check)
    if _needs_consent(selected_checks):
        ensure_consent(assume_yes=args.yes)

    progress_enabled = output == "table" and not watch_interval
    stream = sys.stderr

    def _progress_cb(msg: str) -> None:
        _progress(stream, msg, progress_enabled)

    def _run_once() -> tuple[DiagnosticReport, int]:
        rep = build_report(
            check=args.check,
            target=args.target,
            timeout=args.timeout,
            probe_samples=max(1, int(args.probe_samples)),
            progress=_progress_cb,
        )
        _progress_done(stream, progress_enabled)
        return rep, calculate_exit_code(rep)

    if watch_interval:
        import time
        try:
            while True:
                report, _exit = _run_once()
                sys.stdout.write("\x1b[2J\x1b[H")
                sys.stdout.write(_render_for(report, output, args.verbose, args.lang) + "\n")
                sys.stdout.flush()
                time.sleep(watch_interval)
        except KeyboardInterrupt:
            return 0

    report, exit_code = _run_once()
    print(_render_for(report, output, args.verbose, args.lang))

    if args.history:
        try:
            history_module.append_entry(build_json_payload(report))
        except Exception as exc:  # noqa: BLE001
            print(f"history append failed: {exc}", file=sys.stderr)

    return exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
