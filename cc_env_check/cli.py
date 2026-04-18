from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import os
import pathlib
import platform
import socket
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


def _wanted(check: str, item: str) -> bool:
    return check == "all" or check == item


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

    local: dict[str, CheckResult] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {}
        if _wanted(check, "lan"):
            futures["lan_ip"] = pool.submit(collect_lan_ip)
        if _wanted(check, "ipv6"):
            futures["ipv6"] = pool.submit(collect_ipv6)
        if _wanted(check, "dns"):
            futures["dns_servers"] = pool.submit(
                collect_dns_servers, platform_name=platform_name, runner=runner
            )
        if _wanted(check, "proxy"):
            futures["proxy_envs"] = pool.submit(collect_proxy_envs, env)

        cli_tz_future = pool.submit(
            collect_cli_timezone, env=env, platform_name=platform_name, runner=runner
        ) if _wanted(check, "timezone") else None

        system_proxy_future = pool.submit(
            collect_system_proxy, platform_name=platform_name, runner=runner
        ) if _wanted(check, "system-proxy") else None

        dns_pollution_future = pool.submit(
            collect_dns_pollution, "api.anthropic.com", timeout
        ) if _wanted(check, "dns-pollution") else None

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
        ) if _wanted(check, "anthropic") else None

        public_future = pool.submit(
            fetch_public_network_info, session=http_client
        ) if _wanted(check, "public") else None

        dual_stack_future = pool.submit(
            fetch_dual_stack
        ) if _wanted(check, "dual-stack") else None

        progress("并行采集本地 / 系统代理 / DNS 污染 / Anthropic / 公网 / 双栈...")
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
        dns_pollution = _resolve(dns_pollution_future)
        anthropic = _resolve(anthropic_future)
        public_network = _resolve(public_future)
        dual_stack = _resolve(dual_stack_future)

    reputation: dict[str, CheckResult] = {}
    warnings: list[str] = []
    timezone = CheckResult(status="warning", source="comparison", value="skipped")
    proxy_effective: CheckResult | None = None

    if public_network is not None:
        if public_network.status == "ok":
            public_ip = public_network.value.get("ip", "")
            public_network.value["source"] = public_network.source
            if _wanted(check, "reputation"):
                progress("查询 IP 风险与滥用记录...")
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

            if cli_timezone and _wanted(check, "timezone"):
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
            if _wanted(check, "proxy-effective") and (proxy_envs_value or system_proxy_enabled):
                progress("验证代理是否实际生效...")
                proxy_effective = fetch_proxy_effective(public_ip)
        else:
            if _wanted(check, "reputation"):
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
        },
        system_proxy=system_proxy,
        dns_pollution=dns_pollution,
        anthropic=anthropic,
        dual_stack=dual_stack,
        proxy_effective=proxy_effective,
    )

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
