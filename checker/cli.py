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
    collect_dns_pollution,
    collect_dns_servers,
    collect_ipv6,
    collect_lan_ip,
    collect_proxy_envs,
    collect_system_proxy,
    collect_tun_mode,
    compare_timezones,
    timezone_offset_from_name,
)
from .models import CheckResult, DiagnosticReport
from .providers import (
    URLJSONClient,
    fetch_dual_stack,
    fetch_proxy_effective,
    fetch_proxycheck_risk,
    fetch_public_network_info,
    fetch_stopforumspam,
)
from .renderers import render_json, render_table

CHECK_ITEMS = {
    "all",
    "lan",
    "ipv6",
    "dns",
    "dns-pollution",
    "proxy",
    "system-proxy",
    "public",
    "anthropic",
    "reputation",
    "timezone",
    "dual-stack",
    "proxy-effective",
}

CHECK_DEPENDENCIES = {
    "reputation": {"public"},
    "timezone": {"public"},
    "proxy-effective": {"public", "proxy", "system-proxy"},
}

EXTERNAL_CHECK_ITEMS = {
    "public",
    "reputation",
    "dns-pollution",
    "anthropic",
    "dual-stack",
    "proxy-effective",
}

CHECK_LABELS = {
    "lan": "局域网 IP",
    "ipv6": "IPv6",
    "dns": "DNS",
    "proxy": "环境变量代理",
    "system-proxy": "系统代理",
    "public": "公网",
    "reputation": "IP 风险",
    "timezone": "时区",
    "dns-pollution": "DNS 污染",
    "anthropic": "Anthropic 端点",
    "dual-stack": "双栈",
    "proxy-effective": "代理生效",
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
        "public",
        "reputation",
        "timezone",
        "dns-pollution",
        "anthropic",
        "dual-stack",
        "proxy-effective",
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
        "  - ipapi.co / ipwho.is        （公网 IP 归属地）\n"
        "  - proxycheck.io              （风险评分）\n"
        "  - stopforumspam.org          （滥用记录）\n"
        "  - 1.1.1.1 / 8.8.8.8 (DoH)   （DNS 污染检测）\n"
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


def apply_contextual_interpretation(report: DiagnosticReport) -> DiagnosticReport:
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

    return report


def build_report(
    http_client=None,
    env=None,
    runner=None,
    platform_name=None,
    check: str = "all",
    target: str | None = None,
    timeout: int = 6,
    progress=None,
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
            futures["lan_ip"] = pool.submit(collect_lan_ip)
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

        system_proxy_future = pool.submit(
            collect_system_proxy, platform_name=platform_name, runner=runner
        ) if "system-proxy" in selected_checks else None
        tun_mode_future = pool.submit(
            collect_tun_mode, platform_name=platform_name, runner=runner
        ) if "proxy-effective" in selected_checks else None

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
            collect_anthropic_endpoints, hosts=anthropic_hosts, timeout=timeout
        ) if "anthropic" in selected_checks else None

        public_future = pool.submit(
            fetch_public_network_info, session=http_client
        ) if "public" in selected_checks else None

        message = _progress_message(selected_checks - {"dual-stack", "reputation", "proxy-effective"})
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
        system_proxy = _resolve(system_proxy_future)
        tun_mode = _resolve(tun_mode_future)
        dns_pollution = _resolve(dns_pollution_future)
        anthropic = _resolve(anthropic_future)
        public_network = _resolve(public_future)

    dual_stack = None
    if "dual-stack" in selected_checks:
        progress("执行检查: 双栈")
        try:
            dual_stack = fetch_dual_stack()
        except Exception as exc:
            dual_stack = CheckResult(status="error", source="dual-stack", error=str(exc))

    reputation: dict[str, CheckResult] = {}
    warnings: list[str] = []
    timezone = CheckResult(status="warning", source="comparison", value="skipped")
    proxy_effective: CheckResult | None = None

    if public_network is not None:
        if public_network.status == "ok":
            public_ip = public_network.value.get("ip", "")
            public_network.value["source"] = public_network.source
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
        tun_mode=tun_mode,
        dns_pollution=dns_pollution,
        anthropic=anthropic,
        dual_stack=dual_stack,
        proxy_effective=proxy_effective,
    )

    report = apply_contextual_interpretation(report)
    findings, summary = analyzer.analyze(report)
    report.findings = findings
    report.summary = summary
    return report


def calculate_exit_code(report: DiagnosticReport) -> int:
    if report.anthropic is not None and report.anthropic.status == "error":
        return 1
    if report.public_network.status == "error":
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
    parser.add_argument("--yes", action="store_true", help="skip first-run consent prompt")
    args = parser.parse_args(argv)
    if args.check not in CHECK_ITEMS:
        parser.error(f"--check must be one of: {', '.join(sorted(CHECK_ITEMS))}")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    selected_checks = _expand_checks(args.check)
    if _needs_consent(selected_checks):
        ensure_consent(assume_yes=args.yes)

    progress_enabled = not args.as_json
    stream = sys.stderr

    def _progress_cb(msg: str) -> None:
        _progress(stream, msg, progress_enabled)

    report = build_report(
        check=args.check,
        target=args.target,
        timeout=args.timeout,
        progress=_progress_cb,
    )
    _progress_done(stream, progress_enabled)

    if args.as_json:
        print(render_json(report))
    else:
        print(render_table(report, verbose=args.verbose))
    return calculate_exit_code(report)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
