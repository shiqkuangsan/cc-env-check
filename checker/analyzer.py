from __future__ import annotations

import ipaddress
from typing import Iterable

from .models import CheckResult, DiagnosticReport, Finding

SEVERITY_ORDER = {"critical": 0, "error": 1, "warning": 2, "info": 3}


def _is_private_or_local(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _country_of(result: CheckResult | None) -> str:
    if not result or result.status != "ok" or not isinstance(result.value, dict):
        return ""
    return (result.value.get("country") or "").strip()


def _isp_of(result: CheckResult | None) -> str:
    if not result or result.status != "ok" or not isinstance(result.value, dict):
        return ""
    return (result.value.get("isp") or "").strip()


def _append(findings: list[Finding], severity: str, title: str, advice: str, related: list[str]) -> None:
    findings.append(Finding(severity=severity, title=title, advice=advice, related=related))


def analyze(report: DiagnosticReport) -> tuple[list[Finding], str]:
    findings: list[Finding] = []

    anthropic = report.anthropic
    if anthropic is not None:
        if anthropic.status == "error":
            _append(
                findings,
                "critical",
                "Anthropic 核心端点不可达",
                "检查代理/DNS/防火墙；确认 api.anthropic.com / claude.ai 能走 443 出去",
                ["anthropic"],
            )
        elif anthropic.status == "warning":
            _append(
                findings,
                "warning",
                "Anthropic 部分端点异常",
                "查看 verbose 日志，确认具体端点延迟或握手问题",
                ["anthropic"],
            )

    pollution = report.dns_pollution
    if pollution is not None and pollution.status == "error":
        _append(
            findings,
            "critical",
            "DNS 解析结果与可信 DoH 不一致，疑似被污染",
            "在代理客户端启用 DoH/DoT 或 fake-ip 模式；或将系统 DNS 换成 1.1.1.1 / 8.8.8.8",
            ["dns_pollution"],
        )
    elif pollution is not None and pollution.details.get("reason") == "local_stub_mismatch":
        _append(
            findings,
            "warning",
            "本地 DNS stub 与 DoH 结果不同",
            "你在用 dnsmasq / fake-ip / TUN 时这可能是预期行为；重点确认上游 DNS 和 Clash DNS 配置是否符合预期",
            ["dns_pollution", "dns_servers"],
        )

    tz_result = report.timezone
    if tz_result and tz_result.status == "error":
        _append(
            findings,
            "error",
            "本机时区与公网出口时区不一致",
            "统一为实际出口所在时区，避免服务端风控或日志异常",
            ["timezone"],
        )

    dual = report.dual_stack
    if dual and dual.status == "error":
        value = dual.value if isinstance(dual.value, dict) else {}
        v4_country = (value.get("v4") or {}).get("country", "")
        v6_country = (value.get("v6") or {}).get("country", "")
        _append(
            findings,
            "error",
            f"IPv4({v4_country or '?'}) / IPv6({v6_country or '?'}) 出口归属不一致",
            "在代理客户端开启 IPv6 代理，或在系统层禁用 IPv6，避免分流裸奔",
            ["dual_stack"],
        )

    ipv6_result = report.local.get("ipv6") if report.local else None
    proxy_env_result = report.local.get("proxy_envs") if report.local else None
    has_proxy_env = bool(proxy_env_result and proxy_env_result.value)
    public_country = _country_of(report.public_network)
    if (
        ipv6_result
        and ipv6_result.status == "ok"
        and has_proxy_env
        and public_country
        and public_country.lower() not in {"china", "中国"}
        and dual is None
    ):
        _append(
            findings,
            "warning",
            "IPv4 走代理但 IPv6 可能直连",
            "在代理客户端启用 IPv6 代理或禁用本机 IPv6",
            ["ipv6", "proxy_envs"],
        )

    proxy_eff = report.proxy_effective
    if proxy_eff and proxy_eff.status == "error":
        _append(
            findings,
            "error",
            "代理出口 IP 与直连 IP 相同",
            "要么 env 代理被系统 tun/fake-ip 兜底（通常无害），要么 env 代理实际未生效；检查代理软件端口与 HTTPS_PROXY 指向",
            ["proxy_effective"],
        )

    dns_result = report.local.get("dns_servers") if report.local else None
    if (
        dns_result
        and dns_result.status == "ok"
        and isinstance(dns_result.value, list)
        and public_country
        and public_country.lower() not in {"china", "中国"}
    ):
        local_dns = any(_is_private_or_local(ip) for ip in dns_result.value)
        if local_dns:
            _append(
                findings,
                "warning",
                "DNS 走本地路由，但公网出口在海外",
                "CDN 会按 DNS 源调度至本地，建议在代理客户端用 fake-ip 或远程 DNS",
                ["dns_servers", "public_network"],
            )

    risk = report.reputation.get("risk") if report.reputation else None
    if risk and risk.status == "error":
        score = (risk.value or {}).get("risk_score", "?")
        _append(
            findings,
            "error",
            f"出口 IP 风险分过高（{score}/100）",
            "更换代理节点；高风险 IP 会触发风控 / 登录验证",
            ["reputation.risk"],
        )

    abuse = report.reputation.get("abuse") if report.reputation else None
    if abuse and abuse.status == "error":
        _append(
            findings,
            "error",
            "出口 IP 在 StopForumSpam 有高置信滥用记录",
            "更换代理节点",
            ["reputation.abuse"],
        )

    system_proxy = report.system_proxy
    if (
        system_proxy
        and system_proxy.status == "ok"
        and isinstance(system_proxy.value, dict)
        and system_proxy.value.get("enabled")
        and not has_proxy_env
    ):
        _append(
            findings,
            "warning",
            "系统代理已开但进程环境变量未设置",
            "CC / Python 不会走系统代理，需手动 export HTTPS_PROXY",
            ["system_proxy"],
        )

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    summary = compute_summary(report, findings)
    return findings, summary


def compute_summary(report: DiagnosticReport, findings: Iterable[Finding]) -> str:
    findings = list(findings)
    critical = [f for f in findings if f.severity == "critical"]
    errors = [f for f in findings if f.severity == "error"]
    warnings_ = [f for f in findings if f.severity == "warning"]

    if report.anthropic and report.anthropic.status == "error":
        return "❌ Anthropic 核心端点不可达，CC 大概率无法使用"
    if critical:
        return f"❌ 发现 {len(critical)} 项严重问题，建议优先处理"
    if errors:
        return f"⚠️ 发现 {len(errors)} 项需修复问题"
    if warnings_:
        return f"⚠️ 发现 {len(warnings_)} 项需关注警告"
    return "✅ 环境良好，未发现风险信号"


def top_findings(findings: list[Finding], limit: int = 3) -> list[Finding]:
    return findings[:limit]
