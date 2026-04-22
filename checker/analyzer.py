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


MTU_FINGERPRINTS: dict[int, str] = {
    1500: "Ethernet",
    1492: "PPPoE",
    1480: "GRE / 6in4",
    1476: "6to4",
    1472: "PPTP",
    1436: "OpenVPN TAP",
    1420: "WireGuard",
    1406: "WireGuard (v6)",
    1400: "IKEv2",
    1380: "IPsec",
    1280: "IPv6 min MTU",
}


def classify_mtu(mtu: int | None) -> str:
    if mtu is None:
        return ""
    return MTU_FINGERPRINTS.get(int(mtu), "")


_IPV6_TEREDO = ipaddress.ip_network("2001::/32")
_IPV6_6TO4 = ipaddress.ip_network("2002::/16")
_IPV6_DOC = ipaddress.ip_network("2001:db8::/32")
_IPV6_GUA = ipaddress.ip_network("2000::/3")


def classify_ipv6(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return "none"
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return "invalid"
    if addr.version != 6:
        return "not-ipv6"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr in _IPV6_DOC:
        return "documentation"
    if addr in _IPV6_TEREDO:
        return "teredo"
    if addr in _IPV6_6TO4:
        return "6to4"
    if addr.is_private:
        return "ula"
    if addr in _IPV6_GUA:
        return "gua-native"
    return "unknown"


FAKE_IP_NETWORKS = (
    ipaddress.ip_network("198.18.0.0/15"),   # RFC 2544 benchmarking; de facto Clash / mihomo / Surge fake-ip default
)


WELL_KNOWN_PUBLIC_DNS = frozenset({
    "1.1.1.1", "1.0.0.1",                           # Cloudflare
    "8.8.8.8", "8.8.4.4",                           # Google
    "9.9.9.9", "149.112.112.112",                   # Quad9
    "208.67.222.222", "208.67.220.220",             # OpenDNS
    "223.5.5.5", "223.6.6.6",                       # AliDNS
    "114.114.114.114", "114.114.115.115",           # 114DNS
    "180.76.76.76",                                 # BaiduDNS
    "119.29.29.29", "182.254.116.116",              # DNSPod
    "94.140.14.14", "94.140.15.15",                 # AdGuard
    "76.76.19.19", "76.223.122.150",                # Control D / NextDNS
    "4.2.2.1", "4.2.2.2",                           # Level3
    "2606:4700:4700::1111", "2606:4700:4700::1001", # Cloudflare v6
    "2001:4860:4860::8888", "2001:4860:4860::8844", # Google v6
    "2620:fe::fe", "2620:fe::9",                    # Quad9 v6
    "2400:3200::1", "2400:3200:baba::1",            # AliDNS v6
})


def _classify_dns_ip(ip: str) -> str:
    value = (ip or "").strip()
    if not value:
        return "unknown"
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "unknown"
    if str(addr) in WELL_KNOWN_PUBLIC_DNS:
        return "public-resolver"
    if addr.is_loopback or str(addr) in {"0.0.0.0", "::"}:
        return "local-stub"
    if addr.is_link_local:
        return "link-local"
    if addr.version == 4 and any(addr in net for net in FAKE_IP_NETWORKS):
        return "fake-ip"
    if addr.is_private:
        return "local-gateway"
    return "isp-or-custom"


def classify_dns_servers(servers: list[str]) -> dict[str, object]:
    servers = [str(s) for s in (servers or [])]
    categories = {ip: _classify_dns_ip(ip) for ip in servers}
    cats = set(categories.values())
    if not cats:
        dominant = "unknown"
    elif len(cats) == 1:
        dominant = next(iter(cats))
    elif "fake-ip" in cats:
        dominant = "fake-ip"
    elif "local-stub" in cats:
        dominant = "local-stub"
    else:
        dominant = "mixed"
    return {"servers": servers, "categories": categories, "dominant": dominant}


def _is_fake_ip(value: str) -> bool:
    value = (value or "").strip()
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in FAKE_IP_NETWORKS)


def _is_tun_intercepting(report: DiagnosticReport) -> bool:
    """True when system default route is taken over by a TUN/WG/tap interface."""
    tun = report.tun_mode
    if not tun or not isinstance(tun.value, dict):
        return False
    return (tun.value.get("mode") or "").strip().lower() == "intercepting"


def _is_flow_proxied(report: DiagnosticReport) -> bool:
    """True when traffic is clearly being taken over by a proxy client.

    Covers both hard interception (TUN owning default route) and soft
    interception (Clash/mihomo fake-ip + Cloudflare WARP/Gateway), so that
    side-effects like ``proxy == direct`` or ``DNS stub mismatch`` can be
    recognized as expected rather than flagged as real problems.
    """
    if _is_tun_intercepting(report):
        return True
    if _collect_fake_ip_hits(report):
        return True
    cf = report.cf_trace
    if cf and isinstance(cf.value, dict):
        warp = (cf.value.get("warp") or "").strip().lower()
        gateway = (cf.value.get("gateway") or "").strip().lower()
        if warp in {"on", "plus"} or gateway == "on":
            return True
    return False


def _collect_fake_ip_hits(report: DiagnosticReport) -> dict[str, list[str]]:
    """Return {source_label: [ip, ...]} for each context where fake-ip IPs appear."""
    hits: dict[str, list[str]] = {}

    dns_pollution = report.dns_pollution
    if dns_pollution and isinstance(dns_pollution.value, dict):
        local_records = dns_pollution.value.get("local") or []
        fakes = [ip for ip in local_records if _is_fake_ip(ip)]
        if fakes:
            hits["dns_pollution.local"] = fakes

    dns_servers = report.local.get("dns_servers") if report.local else None
    if dns_servers and dns_servers.status == "ok" and isinstance(dns_servers.value, list):
        fakes = [ip for ip in dns_servers.value if _is_fake_ip(ip)]
        if fakes:
            hits["dns_servers"] = fakes

    return hits


def _append(
    findings: list[Finding],
    severity: str,
    title: str,
    advice: str,
    related: list[str],
    *,
    is_expected: bool = False,
    expected_reason: str = "",
    action_type: str = "investigate",
) -> None:
    findings.append(
        Finding(
            severity=severity,
            title=title,
            advice=advice,
            related=related,
            is_expected=is_expected,
            expected_reason=expected_reason,
            action_type=action_type,
        )
    )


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
                action_type="change-proxy",
            )
        elif anthropic.status == "warning":
            _append(
                findings,
                "warning",
                "Anthropic 部分端点异常",
                "查看 verbose 日志，确认具体端点延迟或握手问题",
                ["anthropic"],
                action_type="investigate",
            )

        if isinstance(anthropic.value, dict):
            for endpoint in anthropic.value.get("endpoints") or []:
                if not isinstance(endpoint, dict):
                    continue
                host = endpoint.get("host") or ""
                if not host:
                    continue
                if not endpoint.get("reachable"):
                    _append(
                        findings,
                        "error",
                        f"{host} 连接失败",
                        "可能是 DNS 污染 / 防火墙丢包 / 代理节点出站受限；优先换代理节点或检查 DNS",
                        ["anthropic"],
                        action_type="change-node",
                    )
                    continue
                tls_ms = endpoint.get("tls_ms")
                if isinstance(tls_ms, (int, float)) and tls_ms > 3000:
                    _append(
                        findings,
                        "warning",
                        f"{host} TLS 握手 {int(tls_ms)}ms 偏慢",
                        "代理节点到 Anthropic 后端质量不佳；CC 会话期间可能间歇超时，考虑换更近的节点",
                        ["anthropic"],
                        action_type="change-node",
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
        _append(findings, "critical", title, advice, related, action_type="change-node")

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
            action_type="change-node",
        )

    pollution = report.dns_pollution
    if pollution is not None and pollution.status == "error":
        _append(
            findings,
            "critical",
            "DNS 解析结果与可信 DoH 不一致，疑似被污染",
            "在代理客户端启用 DoH/DoT 或 fake-ip 模式；或将系统 DNS 换成 1.1.1.1 / 8.8.8.8",
            ["dns_pollution"],
            action_type="fix-dns",
        )
    elif pollution is not None and pollution.details.get("reason") == "local_stub_mismatch":
        proxied = _is_flow_proxied(report)
        _append(
            findings,
            "warning",
            "本地 DNS stub 与 DoH 结果不同",
            "你在用 dnsmasq / fake-ip / TUN 时这可能是预期行为；重点确认上游 DNS 和 Clash DNS 配置是否符合预期",
            ["dns_pollution", "dns_servers"],
            is_expected=proxied,
            expected_reason="proxy_routed" if proxied else "",
            action_type="ignore" if proxied else "fix-dns",
        )

    tz_result = report.timezone
    if tz_result and tz_result.status == "error":
        _append(
            findings,
            "error",
            "本机时区与公网出口时区不一致",
            "统一为实际出口所在时区，避免服务端风控或日志异常",
            ["timezone"],
            action_type="investigate",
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
            action_type="enable-ipv6-proxy",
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
            action_type="enable-ipv6-proxy",
        )

    proxy_eff = report.proxy_effective
    if proxy_eff and proxy_eff.status == "error":
        proxied = _is_flow_proxied(report)
        _append(
            findings,
            "warning" if proxied else "error",
            "代理出口 IP 与直连 IP 相同",
            "要么 env 代理被系统 tun/fake-ip 兜底（通常无害），要么 env 代理实际未生效；检查代理软件端口与 HTTPS_PROXY 指向",
            ["proxy_effective"],
            is_expected=proxied,
            expected_reason="proxy_routed" if proxied else "",
            action_type="ignore" if proxied else "change-proxy",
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
                action_type="fix-dns",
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
            action_type="change-node",
        )

    abuse = report.reputation.get("abuse") if report.reputation else None
    if abuse and abuse.status == "error":
        _append(
            findings,
            "error",
            "出口 IP 在 StopForumSpam 有高置信滥用记录",
            "更换代理节点",
            ["reputation.abuse"],
            action_type="change-node",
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
            action_type="change-node",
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
            action_type="change-node",
        )

    routing = report.routing_status
    if routing and routing.status == "warning":
        _append(
            findings,
            "warning",
            "出口前缀路由可见性不足或未宣告",
            "当前前缀在路由视角下信息不足；继续观察或更换更稳定的节点",
            ["routing_status"],
            action_type="investigate",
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
            action_type="change-node",
        )
    elif asn_is_hosting:
        isp = (asn_type.value.get("isp") or asn_type.value.get("org") or "")
        _append(
            findings,
            "warning",
            "出口 IP 属于数据中心 / 机房 ASN",
            f"Anthropic 可能对 {isp or '机房 ASN'} 加强风控，建议换住宅 / ISP 节点",
            ["asn_type"],
            action_type="change-node",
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
                action_type="investigate",
            )

    if cf_trace and cf_trace.status == "ok" and isinstance(cf_trace.value, dict):
        cf_warp = (cf_trace.value.get("warp") or "").strip().lower()
        cf_gateway = (cf_trace.value.get("gateway") or "").strip().lower()
        if cf_warp in {"on", "plus"} or cf_gateway == "on":
            labels = []
            if cf_warp == "on":
                labels.append("WARP")
            elif cf_warp == "plus":
                labels.append("WARP+")
            if cf_gateway == "on":
                labels.append("Zero Trust")
            _append(
                findings,
                "warning",
                f"出口流量经 Cloudflare {'/'.join(labels)}，非住宅直连",
                "Cloudflare 视角显示你的流量正通过 WARP / Zero Trust；出口 IP 属于 Cloudflare，不是真实家宽 ISP",
                ["cf_trace"],
                action_type="change-proxy",
            )

    fake_ip_hits = _collect_fake_ip_hits(report)
    if fake_ip_hits:
        sample_ips: list[str] = []
        for ips in fake_ip_hits.values():
            sample_ips.extend(ips)
        sample_ips = sorted(set(sample_ips))[:4]
        related_fields = []
        if "dns_pollution.local" in fake_ip_hits:
            related_fields.append("dns_pollution")
        if "dns_servers" in fake_ip_hits:
            related_fields.append("dns_servers")
        _append(
            findings,
            "warning",
            f"检测到 fake-ip 网段地址（{', '.join(sample_ips)}）",
            "Clash / mihomo / Surge 等代理软件在 TUN 模式下常用 198.18/15 或 28.0.0.0/8 作为假 IP；说明流量被代理客户端接管",
            related_fields or ["dns_pollution"],
            is_expected=True,
            expected_reason="fake_ip_by_design",
            action_type="ignore",
        )

    locale_obj = report.system_locale
    if (
        locale_obj
        and locale_obj.status == "ok"
        and isinstance(locale_obj.value, dict)
        and report.public_network
        and report.public_network.status == "ok"
        and isinstance(report.public_network.value, dict)
    ):
        locale_region = (locale_obj.value.get("region") or "").strip().upper()
        pub_cc = (
            report.public_network.value.get("country_code")
            or report.public_network.value.get("country")
            or ""
        ).strip().upper()
        if locale_region and pub_cc and len(locale_region) == 2 and len(pub_cc) == 2 and locale_region != pub_cc:
            _append(
                findings,
                "info",
                f"系统语言地区({locale_region}) 与公网出口({pub_cc}) 不一致",
                "常见于出海代理或差旅场景；若追求住宅/原生 IP，建议选择与系统语言一致地区的节点",
                ["system_locale", "public_network"],
                action_type="investigate",
            )

    tun_mode_obj = report.tun_mode
    if (
        tun_mode_obj
        and tun_mode_obj.status == "ok"
        and isinstance(tun_mode_obj.value, dict)
        and tun_mode_obj.value.get("mode") == "intercepting"
    ):
        route_iface = tun_mode_obj.value.get("route_interface") or ""
        suffix = f"（出接口 {route_iface}）" if route_iface else ""
        _append(
            findings,
            "warning",
            f"系统默认路由已被 TUN 接管{suffix}",
            "当前所有流量走 TUN 代理出口，公网 IP 属于代理提供方而非本地 ISP；若需住宅/原生 IP 请关闭 TUN",
            ["tun_mode", "default_route"],
            action_type="investigate",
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
            action_type="change-proxy",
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

    cf_value = report.cf_trace.value if report.cf_trace and isinstance(report.cf_trace.value, dict) else {}
    cf_warp = (cf_value.get("warp") or "").strip().lower()
    cf_gateway = (cf_value.get("gateway") or "").strip().lower()
    cf_proxy_on = cf_warp in {"on", "plus"} or cf_gateway == "on"

    tun_value = report.tun_mode.value if report.tun_mode and isinstance(report.tun_mode.value, dict) else {}
    tun_mode_str = (tun_value.get("mode") or "").strip().lower()
    tun_intercepting = tun_mode_str == "intercepting"

    fake_ip_present = bool(_collect_fake_ip_hits(report))

    if blocked:
        return "blocked", confidence
    if risk_score >= 70 or abuse_bad or rpki_bad or not bgp_consistent:
        return "high-risk", confidence
    if cf_proxy_on or tun_intercepting or fake_ip_present:
        return "likely-proxy", confidence if confidence != "low" else "medium"
    if asn_kind in {"hosting", "datacenter"}:
        return "likely-datacenter", confidence
    if confidence == "low":
        return "inconclusive", "low"
    if not asn_known:
        return "inconclusive", confidence
    if asn_kind in {"isp", "business"} and risk_score < 30 and not abuse_bad and not rpki_bad:
        return "likely-isp-native", confidence
    return "inconclusive", confidence


def compute_dimension_status(
    report: DiagnosticReport,
    findings: Iterable[Finding],
) -> dict[str, str]:
    """Return {ipv4, ipv6, dns, tun, anthropic} → ok / warn / error / skip.

    Designed so that an AI reading the dumped table can glance at five
    dimensions instead of parsing the full report.
    """
    findings = list(findings)
    status: dict[str, str] = {}

    # --- ipv4 ---
    pub = report.public_network
    if pub is None or pub.status == "error":
        status["ipv4"] = "error"
    else:
        proxied = _is_flow_proxied(report)
        has_proxy_env = bool(
            report.local
            and report.local.get("proxy_envs")
            and report.local["proxy_envs"].value
        )
        if proxied or has_proxy_env:
            status["ipv4"] = "warn"
        else:
            status["ipv4"] = "ok"

    # --- ipv6 ---
    ipv6_res = report.local.get("ipv6") if report.local else None
    if ipv6_res is None or not ipv6_res.value or ipv6_res.status == "error":
        status["ipv6"] = "skip"
    elif ipv6_res.status == "warning":
        status["ipv6"] = "skip"
    else:
        kind = classify_ipv6(str(ipv6_res.value or ""))
        if kind == "gua-native":
            has_proxy_env = bool(
                report.local
                and report.local.get("proxy_envs")
                and report.local["proxy_envs"].value
            )
            status["ipv6"] = "warn" if has_proxy_env else "ok"
        elif kind in {"6to4", "teredo"}:
            status["ipv6"] = "warn"
        elif kind in {"link-local", "ula", "loopback"}:
            status["ipv6"] = "skip"
        else:
            status["ipv6"] = "skip"

    # --- dns ---
    dns_servers = report.local.get("dns_servers") if report.local else None
    pollution = report.dns_pollution
    if dns_servers is None or dns_servers.status == "error":
        status["dns"] = "error"
    elif pollution and pollution.status == "error":
        status["dns"] = "error"
    elif pollution and pollution.details.get("reason") == "local_stub_mismatch":
        status["dns"] = "warn"
    else:
        status["dns"] = "ok"

    # --- tun ---
    tun = report.tun_mode
    if tun is None or tun.status == "error":
        status["tun"] = "skip"
    elif isinstance(tun.value, dict):
        mode = (tun.value.get("mode") or "").strip().lower()
        if mode == "intercepting":
            status["tun"] = "error"
        elif _collect_fake_ip_hits(report):
            # soft interception: TUN not on default route but fake-ip leakage
            status["tun"] = "warn"
        elif mode == "idle":
            status["tun"] = "warn"
        elif mode == "none":
            status["tun"] = "ok"
        else:
            status["tun"] = "skip"
    else:
        status["tun"] = "skip"

    # --- anthropic ---
    anth = report.anthropic
    if anth is None:
        status["anthropic"] = "skip"
    elif anth.status == "error":
        status["anthropic"] = "error"
    elif anth.status == "warning":
        status["anthropic"] = "warn"
    else:
        slow = False
        if isinstance(anth.value, dict):
            for endpoint in anth.value.get("endpoints") or []:
                if not isinstance(endpoint, dict):
                    continue
                tls_ms = endpoint.get("tls_ms")
                if isinstance(tls_ms, (int, float)) and tls_ms > 3000:
                    slow = True
                    break
        status["anthropic"] = "warn" if slow else "ok"

    return status


def compute_summary(
    report: DiagnosticReport,
    findings: Iterable[Finding],
    purity_verdict: str | None = None,
    purity_confidence: str | None = None,
) -> str:
    findings = list(findings)
    critical = [f for f in findings if f.severity == "critical" and not f.is_expected]
    errors = [f for f in findings if f.severity == "error" and not f.is_expected]
    warnings_ = [f for f in findings if f.severity == "warning" and not f.is_expected]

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
    if purity_verdict == "likely-proxy" and not critical and not errors:
        return "⚠️ 出口流量经代理（Cloudflare WARP / Zero Trust / TUN），非住宅/原生 IP"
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
