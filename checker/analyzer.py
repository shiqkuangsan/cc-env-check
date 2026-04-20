from __future__ import annotations

import ipaddress
from typing import Iterable

from .models import CheckResult, DiagnosticReport, Finding

SEVERITY_ORDER = {"critical": 0, "error": 1, "warning": 2, "info": 3}

UNSUPPORTED_REGIONS: dict[str, str] = {
    "CN": "中国大陆",
    "HK": "香港",
    "MO": "澳门",
    "IR": "伊朗",
    "KP": "朝鲜",
    "RU": "俄罗斯",
    "CU": "古巴",
    "SY": "叙利亚",
    "BY": "白俄罗斯",
}

UNSUPPORTED_REGION_NAMES: dict[str, str] = {
    "china": "中国大陆",
    "hong kong": "香港",
    "hongkong": "香港",
    "macao": "澳门",
    "macau": "澳门",
    "iran": "伊朗",
    "north korea": "朝鲜",
    "russia": "俄罗斯",
    "russian federation": "俄罗斯",
    "cuba": "古巴",
    "syria": "叙利亚",
    "belarus": "白俄罗斯",
}


def _country_code_of(result: CheckResult | None) -> str:
    if not result or result.status != "ok" or not isinstance(result.value, dict):
        return ""
    return (result.value.get("country_code") or "").strip().upper()


def _unsupported_region_label(code: str, name: str) -> str:
    code = (code or "").strip().upper()
    if code in UNSUPPORTED_REGIONS:
        return UNSUPPORTED_REGIONS[code]
    key = (name or "").strip().lower()
    if not key:
        return ""
    if key in UNSUPPORTED_REGION_NAMES:
        return UNSUPPORTED_REGION_NAMES[key]
    for needle, label in UNSUPPORTED_REGION_NAMES.items():
        if needle in key:
            return label
    return ""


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

    api_geo_block = False
    if anthropic and isinstance(anthropic.value, dict):
        for endpoint in anthropic.value.get("endpoints") or []:
            if not isinstance(endpoint, dict):
                continue
            host = endpoint.get("host") or ""
            if host != "api.anthropic.com":
                continue
            if endpoint.get("http_status") == 403:
                api_geo_block = True
                break

    pub_code = _country_code_of(report.public_network)
    pub_name = _country_of(report.public_network)
    pub_label = _unsupported_region_label(pub_code, pub_name)

    if pub_label or api_geo_block:
        reasons: list[str] = []
        related: list[str] = []
        if pub_label:
            reasons.append(f"公网 IP 归属 {pub_label}")
            related.append("public_network")
        if api_geo_block:
            reasons.append("api.anthropic.com 返回 403")
            related.append("anthropic")
        title = (
            f"出口 IP 属于 Anthropic 不支持区域（{pub_label}）"
            if pub_label
            else "Anthropic 地理屏蔽（api.anthropic.com 返回 403）"
        )
        advice = (
            "Anthropic 不在港澳台/大陆/伊朗/朝鲜/俄/古巴/叙利亚/白俄 提供服务；"
            "更换为受支持区域的节点（如美/日/新/欧）。命中信号："
            + "；".join(reasons)
        )
        _append(findings, "critical", title, advice, related)

    special_range = report.special_range
    if (
        special_range
        and special_range.status == "error"
        and isinstance(special_range.value, dict)
        and special_range.value.get("is_special")
    ):
        label = special_range.value.get("label") or special_range.value.get("kind") or "unknown"
        _append(
            findings,
            "critical",
            f"出口 IP 属于特殊用途地址（{label}）",
            "当前出口不是正常公网可用地址；检查代理/TUN/fake-ip 设置，或更换节点",
            ["special_range"],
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
        timezone_mismatch = bool(report.timezone and report.timezone.status == "error")
        cf_loc_mismatch = False
        if (
            report.cf_trace
            and report.cf_trace.status == "ok"
            and isinstance(report.cf_trace.value, dict)
            and report.public_network
            and report.public_network.status == "ok"
            and isinstance(report.public_network.value, dict)
        ):
            cf_loc = (report.cf_trace.value.get("loc") or "").strip().upper()
            pub_cc = (
                report.public_network.value.get("country_code")
                or report.public_network.value.get("country")
                or ""
            ).strip().upper()
            cf_loc_mismatch = bool(cf_loc and pub_cc and len(cf_loc) == 2 and len(pub_cc) == 2 and cf_loc != pub_cc)
        if local_dns and (timezone_mismatch or cf_loc_mismatch):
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

    spamhaus = report.spamhaus_drop
    spamhaus_hit = bool(
        spamhaus
        and spamhaus.status == "error"
        and isinstance(spamhaus.value, dict)
        and spamhaus.value.get("hits")
    )
    if spamhaus_hit:
        hits = spamhaus.value.get("hits") or []
        sample = hits[0] if hits else ""
        _append(
            findings,
            "critical",
            "出口 IP 属于 Spamhaus DROP 高危网段",
            f"立即更换节点；命中段：{sample}" if sample else "立即更换节点",
            ["spamhaus_drop"],
        )

    rpki = report.rpki
    if rpki and rpki.status == "error":
        rpki_status = ""
        if isinstance(rpki.value, dict):
            rpki_status = rpki.value.get("status") or ""
        _append(
            findings,
            "error",
            f"前缀 RPKI 校验失败（{rpki_status or 'invalid'}）",
            "该前缀的起源宣告存在异常；建议更换节点，避免使用路由合法性存疑的出口",
            ["rpki"],
        )

    routing = report.routing_status
    if routing and routing.status == "warning":
        _append(
            findings,
            "warning",
            "出口前缀路由可见性不足或未宣告",
            "当前前缀在路由视角下信息不足；继续观察或更换更稳定的节点",
            ["routing_status"],
        )

    asn_type = report.asn_type
    asn_is_hosting = bool(
        asn_type
        and isinstance(asn_type.value, dict)
        and (asn_type.value.get("type") or "").lower() in {"hosting", "datacenter"}
    )

    risk_score = 0
    if risk and isinstance(risk.value, dict):
        try:
            risk_score = int(risk.value.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk_score = 0

    if asn_is_hosting and risk_score >= 70:
        _append(
            findings,
            "critical",
            "出口 IP 属于数据中心 ASN 且风险分极高",
            "强烈建议更换住宅/ISP 代理节点；Anthropic 很可能对此类 IP 风控",
            ["asn_type", "reputation.risk"],
        )
    elif asn_is_hosting:
        isp = (asn_type.value.get("isp") or asn_type.value.get("org") or "")
        _append(
            findings,
            "warning",
            "出口 IP 属于数据中心 / 机房 ASN",
            f"Anthropic 可能对 {isp or '机房 ASN'} 加强风控，建议换住宅 / ISP 节点",
            ["asn_type"],
        )

    cf_trace = report.cf_trace
    if (
        cf_trace
        and cf_trace.status == "ok"
        and isinstance(cf_trace.value, dict)
        and report.public_network
        and report.public_network.status == "ok"
        and isinstance(report.public_network.value, dict)
    ):
        cf_loc = (cf_trace.value.get("loc") or "").strip().upper()
        pub_cc = (
            report.public_network.value.get("country_code")
            or report.public_network.value.get("country")
            or ""
        ).strip().upper()
        if cf_loc and pub_cc and len(cf_loc) == 2 and len(pub_cc) == 2 and cf_loc != pub_cc:
            _append(
                findings,
                "info",
                f"Cloudflare 入口({cf_loc}) 与公网出口({pub_cc}) 归属不一致",
                "通常是 CDN 就近接入；若介意指纹一致性可检查代理分流",
                ["cf_trace", "public_network"],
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

    purity_verdict, purity_confidence = compute_purity(report, findings)
    summary = compute_summary(
        report,
        findings,
        purity_verdict=purity_verdict,
        purity_confidence=purity_confidence,
    )
    return findings, summary


def compute_purity(report: DiagnosticReport, findings: Iterable[Finding]) -> tuple[str, str]:
    findings = list(findings)
    purity_inputs_present = any(
        item is not None
        for item in (
            report.special_range,
            report.asn_type,
            report.spamhaus_drop,
            report.network_info,
            report.rir,
            report.routing_status,
            report.rpki,
            report.cf_trace,
        )
    )
    if not purity_inputs_present:
        return "", ""

    blocked = any(
        finding.related and (
            "special_range" in finding.related
            or "spamhaus_drop" in finding.related
            or "public_network" in finding.related and "不支持区域" in finding.title
        )
        for finding in findings
        if finding.severity == "critical"
    )

    asn_type = report.asn_type
    asn_value = asn_type.value if asn_type and isinstance(asn_type.value, dict) else {}
    asn_kind = (asn_value.get("type") or "").strip().lower()
    asn_known = bool(asn_kind)
    asn_source_ok = bool(asn_type and asn_type.status == "ok")

    network_info_ok = bool(
        report.network_info
        and report.network_info.status == "ok"
        and isinstance(report.network_info.value, dict)
        and report.network_info.value.get("prefix")
    )
    routing_ok = bool(report.routing_status and report.routing_status.status == "ok")
    risk = report.reputation.get("risk") if report.reputation else None
    risk_value = risk.value if risk and isinstance(risk.value, dict) else {}
    risk_known = "risk_score" in risk_value
    spamhaus_done = bool(report.spamhaus_drop and report.spamhaus_drop.status in {"ok", "error"})
    network_asns = []
    if report.network_info and isinstance(report.network_info.value, dict):
        network_asns = [str(item) for item in (report.network_info.value.get("asns") or []) if str(item)]
    routing_origins = []
    if report.routing_status and isinstance(report.routing_status.value, dict):
        routing_origins = [str(item) for item in (report.routing_status.value.get("origins") or []) if str(item)]
    bgp_consistent = not (network_asns and routing_origins) or bool(set(network_asns) & set(routing_origins))

    missing_count = sum(
        not item for item in (asn_source_ok, network_info_ok, routing_ok, risk_known, spamhaus_done)
    )
    if missing_count >= 2:
        confidence = "low"
    elif missing_count == 1:
        confidence = "medium"
    else:
        confidence = "high"

    risk_score = 0
    if risk_known:
        try:
            risk_score = int(risk_value.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk_score = 0

    abuse = report.reputation.get("abuse") if report.reputation else None
    abuse_bad = bool(abuse and abuse.status == "error")
    rpki_bad = bool(report.rpki and report.rpki.status == "error")

    if blocked:
        return "blocked", confidence
    if risk_score >= 70 or abuse_bad or rpki_bad or not bgp_consistent:
        return "high-risk", confidence
    if asn_kind in {"hosting", "datacenter"}:
        return "likely-datacenter", confidence
    if confidence == "low":
        return "inconclusive", "low"
    if not asn_known:
        return "inconclusive", confidence
    if asn_kind in {"isp", "business"} and risk_score < 30 and not abuse_bad and not rpki_bad:
        return "likely-isp-native", confidence
    return "inconclusive", confidence


def compute_summary(
    report: DiagnosticReport,
    findings: Iterable[Finding],
    purity_verdict: str | None = None,
    purity_confidence: str | None = None,
) -> str:
    findings = list(findings)
    critical = [f for f in findings if f.severity == "critical"]
    errors = [f for f in findings if f.severity == "error"]
    warnings_ = [f for f in findings if f.severity == "warning"]

    if report.anthropic and report.anthropic.status == "error":
        return "❌ Anthropic 核心端点不可达，CC 大概率无法使用"
    geo_block = next(
        (
            f
            for f in critical
            if f.title.startswith("Anthropic 地理屏蔽")
            or f.title.startswith("出口 IP 属于 Anthropic 不支持区域")
        ),
        None,
    )
    if geo_block:
        return "❌ 出口 IP 位于 Anthropic 不支持区域，CC 无法使用"
    if (
        report.dual_stack
        and report.dual_stack.status == "warning"
        and (report.dual_stack.error or "").startswith("dual-stack skipped because proxy-configured env")
        and not critical
        and not errors
    ):
        return "⚠️ 已跳过双栈检测：当前代理环境下无法可靠区分 IPv4 / IPv6 出口"
    if purity_verdict == "inconclusive" and not critical and not errors:
        if purity_confidence == "low":
            return "⚠️ Purity 关键信号不足，当前结论不确定"
        return "⚠️ Purity 判定不明确（出口环境处于灰区，ASN 类别或风险分未落入明确区间）"
    if critical:
        return f"❌ 发现 {len(critical)} 项严重问题，建议优先处理"
    if errors:
        return f"⚠️ 发现 {len(errors)} 项需修复问题"
    if warnings_:
        return f"⚠️ 发现 {len(warnings_)} 项需关注警告"
    return "✅ 环境良好，未发现风险信号"


def top_findings(findings: list[Finding], limit: int = 3) -> list[Finding]:
    return findings[:limit]
