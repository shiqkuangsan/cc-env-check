from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import sys

from .analyzer import classify_dns_servers, classify_ipv6, classify_mtu
from .collectors import describe_dns_server
from .i18n import labels as _labels_for
from .models import CheckResult, DiagnosticReport, Finding


def _public_ip_of(report: DiagnosticReport) -> str:
    pn = report.public_network
    if pn and pn.status == "ok" and isinstance(pn.value, dict):
        return (pn.value.get("ip") or "").strip()
    return ""


def cross_verify_urls(ip: str) -> dict[str, str]:
    if not ip:
        return {}
    try:
        canonical = str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError):
        return {}
    return {
        "ping0": f"https://ping0.cc/ip/{canonical}",
        "ippure": f"https://ippure.com/{canonical}",
        "scamalytics": f"https://scamalytics.com/ip/{canonical}",
        "ipinfo": f"https://ipinfo.io/{canonical}",
    }


def build_json_payload(report: DiagnosticReport) -> dict:
    payload = {
        "metadata": report.metadata,
        "local": {name: result.to_dict() for name, result in report.local.items()},
        "public_network": report.public_network.to_dict(),
        "reputation": {name: result.to_dict() for name, result in report.reputation.items()},
        "timezone": report.timezone.to_dict(),
        "warnings": report.warnings,
    }
    if report.cli_timezone is not None:
        payload["cli_timezone"] = report.cli_timezone.to_dict()
    if report.system_proxy is not None:
        payload["system_proxy"] = report.system_proxy.to_dict()
    if report.tun_mode is not None:
        payload["tun_mode"] = report.tun_mode.to_dict()
    if report.default_route is not None:
        payload["default_route"] = report.default_route.to_dict()
    if report.gateway_mac is not None:
        payload["gateway_mac"] = report.gateway_mac.to_dict()
    if report.system_locale is not None:
        payload["system_locale"] = report.system_locale.to_dict()
    if report.dns_pollution is not None:
        payload["dns_pollution"] = report.dns_pollution.to_dict()
    if report.anthropic is not None:
        payload["anthropic"] = report.anthropic.to_dict()
    if report.dual_stack is not None:
        payload["dual_stack"] = report.dual_stack.to_dict()
    if report.proxy_effective is not None:
        payload["proxy_effective"] = report.proxy_effective.to_dict()
    if report.cf_trace is not None:
        payload["cf_trace"] = report.cf_trace.to_dict()
    if report.asn_type is not None:
        payload["asn_type"] = report.asn_type.to_dict()
    if report.spamhaus_drop is not None:
        payload["spamhaus_drop"] = report.spamhaus_drop.to_dict()
    if report.special_range is not None:
        payload["special_range"] = report.special_range.to_dict()
    if report.network_info is not None:
        payload["network_info"] = report.network_info.to_dict()
    if report.rir is not None:
        payload["rir"] = report.rir.to_dict()
    if report.routing_status is not None:
        payload["routing_status"] = report.routing_status.to_dict()
    if report.rpki is not None:
        payload["rpki"] = report.rpki.to_dict()
    if report.purity_verdict:
        payload["purity_verdict"] = report.purity_verdict
    if report.purity_confidence:
        payload["purity_confidence"] = report.purity_confidence
    if report.findings:
        payload["findings"] = [f.to_dict() for f in report.findings]
    if report.summary:
        payload["summary"] = report.summary
    if report.dimension_status:
        payload["dimension_status"] = report.dimension_status
    xv = cross_verify_urls(_public_ip_of(report))
    if xv:
        payload["cross_verify_urls"] = xv
    return payload


def render_json(report: DiagnosticReport) -> str:
    return json.dumps(build_json_payload(report), ensure_ascii=False, indent=2)


_ANSI_RE = None


def _strip_ansi(text: str) -> str:
    global _ANSI_RE
    if _ANSI_RE is None:
        import re
        _ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
    return _ANSI_RE.sub("", text)


def render_markdown(report: DiagnosticReport, lang: str = "zh") -> str:
    labels = _labels_for(lang)
    lines: list[str] = []
    meta = report.metadata or {}
    lines.append(f"# {labels['title']}")
    lines.append("")
    if meta:
        parts = []
        if meta.get("platform"):
            parts.append(f"platform={meta['platform']}")
        if meta.get("python"):
            parts.append(f"python={meta['python']}")
        if meta.get("generated_at"):
            parts.append(f"generated={meta['generated_at']}")
        if parts:
            lines.append("> " + " · ".join(parts))
            lines.append("")
    if report.summary:
        lines.append(f"**Summary**: {report.summary}")
        lines.append("")
    dim_banner = _format_dimension_banner(report.dimension_status)
    if dim_banner:
        lines.append(dim_banner)
        lines.append("")

    rows = _table_rows(report, lang)
    lines.append(f"| {labels['table_col_check']} | {labels['table_col_value']} |")
    lines.append("| --- | --- |")
    for label, value in rows:
        if not label and not value:
            continue
        clean_value = _strip_ansi(value).replace("|", "\\|")
        label_out = label or ""
        lines.append(f"| {label_out} | {clean_value} |")
    lines.append("")

    if report.findings:
        header_text = labels["findings_header"].replace("⚑", "").strip()
        lines.append(f"## {header_text}")
        lines.append("")
        severity_icon = {"critical": "❌", "error": "⚠️", "warning": "⚠️", "info": "ℹ️"}
        expected_prefix = labels.get("expected_side_effect_prefix", "")
        for idx, finding in enumerate(report.findings[:10], start=1):
            if finding.is_expected:
                icon = "ℹ️"
                title = f"{expected_prefix}{finding.title}"
            else:
                icon = severity_icon.get(finding.severity, "•")
                title = finding.title
            lines.append(f"{idx}. {icon} **{title}** — {finding.advice}")
        lines.append("")

    ai_lines = _format_ai_summary(report, lang=lang)
    if ai_lines:
        lines.append("## 🤖 AI 可读摘要")
        lines.append("")
        for line in ai_lines[2:]:
            stripped = line.strip()
            if not stripped:
                continue
            lines.append(f"- {stripped}")
        lines.append("")

    if report.warnings:
        lines.append(f"## {labels['warnings_header']}")
        lines.append("")
        for warning in report.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    xv = cross_verify_urls(_public_ip_of(report))
    if xv:
        lines.append(f"## 💡 {labels['cross_verify_header']}")
        lines.append("")
        lines.append(labels["cross_verify_hint"])
        lines.append("")
        for name, url in xv.items():
            lines.append(f"- [{name}]({url})")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


class C:
    ENABLED = _color_enabled()
    RESET = "\033[0m" if ENABLED else ""
    BOLD = "\033[1m" if ENABLED else ""
    RED = "\033[91m" if ENABLED else ""
    GREEN = "\033[92m" if ENABLED else ""
    YELLOW = "\033[93m" if ENABLED else ""
    CYAN = "\033[96m" if ENABLED else ""
    GRAY = "\033[90m" if ENABLED else ""


def _cw(char: str) -> int:
    codepoint = ord(char)
    if (
        0x2E80 <= codepoint <= 0x303E
        or 0x3040 <= codepoint <= 0x33FF
        or 0x3400 <= codepoint <= 0x4DBF
        or 0x4E00 <= codepoint <= 0x9FFF
        or 0xAC00 <= codepoint <= 0xD7AF
        or 0xF900 <= codepoint <= 0xFAFF
        or 0xFE30 <= codepoint <= 0xFE6F
        or 0xFF00 <= codepoint <= 0xFF60
        or 0x20000 <= codepoint <= 0x2FFFD
    ):
        return 2
    return 1


def _display_length(value: str) -> int:
    cleaned = value.replace(C.RESET, "")
    cleaned = cleaned.replace(C.BOLD, "")
    cleaned = cleaned.replace(C.RED, "")
    cleaned = cleaned.replace(C.GREEN, "")
    cleaned = cleaned.replace(C.YELLOW, "")
    cleaned = cleaned.replace(C.CYAN, "")
    cleaned = cleaned.replace(C.GRAY, "")
    return sum(_cw(char) for char in cleaned)


def _utc_string(offset_seconds: int) -> str:
    total = int(offset_seconds)
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    hours, remainder = divmod(total, 3600)
    minutes = remainder // 60
    return f"UTC{sign}{hours:02d}:{minutes:02d}"


def _paint(status: str, value: str) -> str:
    if status == "ok":
        return f"{C.GREEN}{value}{C.RESET}"
    if status == "warning":
        return f"{C.YELLOW}{value}{C.RESET}"
    if status == "error":
        return f"{C.RED}{value}{C.RESET}"
    return value


def _tag(text: str) -> str:
    return f"{C.GRAY}[{text}]{C.RESET}"


def _truncate(text: str, limit: int = 52) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _show_result(result: CheckResult, fallback: str = "-") -> str:
    if result.status == "error":
        return _paint("error", _truncate(result.error) if result.error else fallback)
    if result.error and result.value in (None, "", []):
        return _paint(result.status, _truncate(result.error))
    if result.value in (None, "", []):
        return _paint(result.status, fallback)
    if isinstance(result.value, str):
        return _paint(result.status, result.value)
    return _paint(result.status, str(result.value))


def _ipv6_hint(ipv6_result: CheckResult, proxy_envs: dict, labels: dict | None = None) -> str:
    labels = labels or {}
    if ipv6_result.status == "ok":
        raw = ipv6_result.value if isinstance(ipv6_result.value, str) else ""
        category = classify_ipv6(raw)
        cat_label_key = f"ipv6_cat_{category.replace('-', '_')}"
        cat_label = labels.get(cat_label_key, category)
        if proxy_envs:
            leak_msg = labels.get("phrase_ipv6_leak_risk", "IPv4 proxied, IPv6 may leak")
            return _tag(f"{cat_label}  {leak_msg}")
        return _tag(cat_label)
    return _tag(labels.get("phrase_ipv6_leak_guard", "blocks IPv6 leak"))


def _public_ip_hint(
    proxy_checked: bool,
    proxy_envs: dict,
    system_proxy: CheckResult | None,
    labels: dict | None = None,
) -> str:
    if not proxy_checked:
        return ""
    labels = labels or {}
    if proxy_envs or (system_proxy and system_proxy.status == "ok" and system_proxy.value and system_proxy.value.get("enabled")):
        return _tag(labels.get("phrase_proxy_used", "proxy in use"))
    return _tag(labels.get("phrase_proxy_unused", "no proxy"))


def _table_rows(report: DiagnosticReport, lang: str = "zh") -> list[tuple[str, str]]:
    L = _labels_for(lang)
    rows: list[tuple[str, str]] = []
    if report.local.get("lan_ip"):
        rows.append((L["lan_ip"], _show_result(report.local["lan_ip"])))
    if report.local.get("ipv6"):
        ipv6 = report.local["ipv6"]
        proxy_envs = (report.local.get("proxy_envs") or CheckResult(status="ok", value={})).value or {}
        rows.append((
            L["ipv6"],
            f"{_show_result(ipv6)}  {_ipv6_hint(ipv6, proxy_envs, L)}",
        ))

    dns_result = report.local.get("dns_servers")
    if dns_result:
        if dns_result.status == "ok" and isinstance(dns_result.value, list):
            classification = classify_dns_servers(dns_result.value)
            categories = classification["categories"]
            lines: list[tuple[str, str]] = []
            for server in dns_result.value:
                cat = categories.get(server, "unknown")
                cat_label = L.get(f"dns_cat_{cat.replace('-', '_')}", cat)
                described = describe_dns_server(server)
                lines.append((server, f"{described}  {_tag(cat_label)}"))
            if lines:
                rows.append((L["dns_servers"], _paint(dns_result.status, lines[0][1])))
                for _ip, item in lines[1:]:
                    rows.append(("", _paint(dns_result.status, item)))
            else:
                rows.append((L["dns_servers"], _show_result(dns_result)))
        else:
            rows.append((L["dns_servers"], _show_result(dns_result)))

    if report.dns_pollution is not None:
        pol = report.dns_pollution
        if pol.status == "ok":
            rows.append((L["dns_pollution"], _paint("ok", L["phrase_consistent_doh"])))
        elif pol.status == "error":
            rows.append((L["dns_pollution"], _paint("error", f"{L['phrase_disjoint']} {_tag(L['phrase_suspect_polluted'])}")))
        elif pol.details.get("reason") == "local_stub_mismatch":
            rows.append((
                L["dns_pollution"],
                _paint("warning", f"{L['phrase_stub_mismatch']}  {_tag(L['phrase_stub_hint'])}"),
            ))
        else:
            rows.append((L["dns_pollution"], _show_result(pol, fallback=L["phrase_undetermined"])))

    rows.append(("", ""))

    proxy_envs_value = (report.local.get("proxy_envs") or CheckResult(status="ok", value={})).value or {}
    proxy_checked = "proxy_envs" in report.local or report.system_proxy is not None
    public_result = report.public_network
    if public_result.status == "ok":
        value = public_result.value or {}
        proxy_hint = _public_ip_hint(proxy_checked, proxy_envs_value, report.system_proxy, L)
        ip_line = value.get("ip", "-")
        if proxy_hint:
            ip_line += "  " + proxy_hint
        rows.append((L["public_ip"], _paint(public_result.status, ip_line)))
        rows.append(
            (
                L["country_region"],
                _paint(
                    public_result.status,
                    f"{value.get('country', '-')} / {value.get('region', '-')}",
                ),
            )
        )
        rows.append((L["city"], _paint(public_result.status, value.get("city", "-"))))
        rows.append((L["isp"], _paint(public_result.status, value.get("isp", "-"))))
        rows.append((L["org"], _paint(public_result.status, value.get("org", "-"))))
        rows.append((L["timezone"], _paint(public_result.status, value.get("timezone", "-"))))
        rows.append((L["public_source"], value.get("source", public_result.source) or public_result.source))
    elif public_result.status == "error":
        rows.append((L["public_request"], _show_result(public_result)))

    if report.dual_stack is not None:
        ds = report.dual_stack
        dsv = ds.value if isinstance(ds.value, dict) else {}
        v4 = dsv.get("v4") or {}
        v6 = dsv.get("v6") or {}
        if ds.status == "ok":
            rows.append((
                L["dual_stack"],
                _paint("ok", f"v4 {v4.get('country','?')} | v6 {v6.get('country','?')}"),
            ))
        elif ds.status == "error":
            rows.append((
                L["dual_stack"],
                _paint("error", f"v4={v4.get('country','?')} ≠ v6={v6.get('country','?')}"),
            ))
        else:
            if (ds.error or "").startswith("dual-stack skipped because proxy-configured env"):
                rows.append((
                    L["dual_stack"],
                    _paint("warning", L["phrase_dual_skipped_proxy"]),
                ))
            else:
                v4_label = v4.get("country", L["phrase_none"]) if v4 else (L["phrase_fail"] if dsv.get("v4_error") else L["phrase_none"])
                v6_label = v6.get("country", L["phrase_none"]) if v6 else (L["phrase_no_ipv6"] if dsv.get("v6_error") else L["phrase_none"])
                rows.append((
                    L["dual_stack"],
                    _paint("warning", f"v4={v4_label} | v6={v6_label}"),
                ))

    rows.append(("", ""))

    if "proxy_envs" in report.local:
        if proxy_envs_value:
            for key, value in proxy_envs_value.items():
                rows.append((key, _paint("warning", value)))
        else:
            rows.append((L["proxy_env_default"], _paint("ok", L["phrase_not_set"])))

    if report.system_proxy is not None:
        sp = report.system_proxy
        if sp.status == "ok":
            spv = sp.value or {}
            if spv.get("enabled"):
                proxies = spv.get("proxies") or {}
                summary = ", ".join(f"{k}={v}" for k, v in proxies.items()) or L["phrase_enabled"]
                rows.append((L["system_proxy"], _paint("warning", summary)))
            else:
                rows.append((L["system_proxy"], _paint("ok", L["phrase_disabled"])))
        else:
            rows.append((L["system_proxy"], _show_result(sp, fallback=L["phrase_unknown"])))

    if report.default_route is not None:
        dr = report.default_route
        if dr.status == "ok" and isinstance(dr.value, dict):
            iface = dr.value.get("interface") or ""
            gw = dr.value.get("gateway") or ""
            mtu = dr.value.get("mtu")
            if iface and gw:
                body = L["phrase_default_route_via"].format(iface=iface, gateway=gw)
            elif iface:
                body = L["phrase_default_route_direct"].format(iface=iface)
            else:
                body = L["phrase_default_route_unknown"]
            if mtu:
                mtu_hint = classify_mtu(mtu)
                mtu_tag = f"MTU {mtu}" + (f" · {mtu_hint}" if mtu_hint else "")
                body = f"{body}  {_tag(mtu_tag)}"
            rows.append((L["default_route"], body))
        else:
            rows.append((L["default_route"], _show_result(dr, fallback=L["phrase_default_route_unknown"])))

    if report.gateway_mac is not None:
        gm = report.gateway_mac
        if gm.status == "ok" and isinstance(gm.value, dict):
            mac = gm.value.get("mac") or ""
            vendor = gm.value.get("vendor") or ""
            category = gm.value.get("category") or "unknown"
            cat_label = L.get(f"oui_cat_{category.replace('-', '_')}", category)
            if vendor:
                body = f"{mac}  {vendor}  {_tag(cat_label)}"
            else:
                body = f"{mac}  {_tag(cat_label)}"
            rows.append((L["gateway_mac"], body))
        else:
            rows.append((L["gateway_mac"], _show_result(gm, fallback=L["phrase_unknown"])))

    if report.system_locale is not None:
        sl = report.system_locale
        if sl.status == "ok" and isinstance(sl.value, dict):
            primary = sl.value.get("primary") or ""
            region = sl.value.get("region") or ""
            body = primary
            if region:
                body = f"{primary}  {_tag(region)}"
            rows.append((L["system_locale"], body))
        else:
            rows.append((L["system_locale"], _show_result(sl, fallback=L["phrase_unknown"])))

    if report.tun_mode is not None:
        tun = report.tun_mode
        if tun.status == "ok":
            tunv = tun.value or {}
            mode = (tunv.get("mode") or "").strip() or (
                "intercepting" if tunv.get("detected") else ("idle" if tunv.get("interfaces") else "none")
            )
            interfaces_list = tunv.get("interfaces") or []
            route_iface = tunv.get("route_interface") or ""
            if mode == "intercepting":
                if route_iface:
                    detail = route_iface
                elif len(interfaces_list) > 3:
                    detail = L["phrase_tun_interface_count"].format(count=len(interfaces_list))
                else:
                    detail = ", ".join(interfaces_list) or L["phrase_tun_detected"]
                rows.append((
                    L["tun_mode"],
                    _paint(
                        "warning",
                        f"{L['phrase_tun_intercepting']}: {detail}  {_tag(L['phrase_tun_intercept_hint'])}",
                    ),
                ))
            elif mode == "idle":
                if len(interfaces_list) > 3:
                    detail = L["phrase_tun_interface_count"].format(count=len(interfaces_list))
                else:
                    detail = ", ".join(interfaces_list)
                body = f"{L['phrase_tun_idle']} ({detail})" if detail else L["phrase_tun_idle"]
                rows.append((L["tun_mode"], _paint("ok", body)))
            else:
                rows.append((L["tun_mode"], _paint("ok", L["phrase_tun_none"])))
        else:
            rows.append((L["tun_mode"], _show_result(tun, fallback=L["phrase_unknown"])))

    if report.proxy_effective is not None:
        pe = report.proxy_effective
        pev = pe.value if isinstance(pe.value, dict) else {}
        if pe.status == "ok":
            rows.append((
                L["proxy_effective"],
                _paint("ok", L["phrase_proxy_neq_direct"].format(
                    proxied=pev.get('proxied_ip','-'),
                    direct=pev.get('direct_ip','-'),
                )),
            ))
        elif pe.status == "error":
            rows.append((
                L["proxy_effective"],
                _paint("error", f"{L['phrase_proxy_eq_direct']} {pev.get('direct_ip','-')}  {_tag(L['phrase_proxy_bypassed_hint'])}"),
            ))
        else:
            if pe.details.get("reason") == "tun_intercept":
                rows.append((
                    L["proxy_effective"],
                    _paint("warning", f"{L['phrase_direct_tun_intercepted']}  {_tag(L['phrase_not_decisive'])}"),
                ))
            else:
                rows.append((
                    L["proxy_effective"],
                    _paint("warning", f"{L['phrase_direct_probe_failed']}  {_tag(L['phrase_proxy_tun_block_hint'])}"),
                ))

    risk_result = report.reputation.get("risk")
    if risk_result:
        if risk_result.value:
            value = risk_result.value
            proxy_flag = L["phrase_yes"] if value.get("proxy") else L["phrase_no"]
            risk_line = f"{value.get('risk_score', '-')}/100 {value.get('risk_level', '-')}"
            if value.get("type"):
                risk_line += f"  {L['phrase_risk_type']} {value['type']}"
            risk_line += f"  {L['phrase_risk_proxy']} {proxy_flag}"
            rows.append((L["ip_risk"], _paint(risk_result.status, risk_line)))
        else:
            rows.append((L["ip_risk"], _show_result(risk_result)))

    abuse_result = report.reputation.get("abuse")
    if abuse_result:
        if abuse_result.value:
            value = abuse_result.value
            if not value.get("appears"):
                rows.append((L["abuse"], _paint("ok", L["phrase_abuse_clean"])))
            else:
                summary = (
                    f"{value.get('confidence', 0):.1f}/100  {L['phrase_abuse_reports']} {value.get('frequency', 0)} {L['phrase_abuse_times']}"
                )
                rows.append((L["abuse"], _paint(abuse_result.status, summary)))
                if value.get("last_seen"):
                    rows.append(("", _paint(abuse_result.status, f"{L['phrase_abuse_last_seen']} {value['last_seen']}")))
        else:
            rows.append((L["abuse"], _show_result(abuse_result)))

    if report.cf_trace is not None:
        cft = report.cf_trace
        if cft.status == "ok" and isinstance(cft.value, dict):
            cv = cft.value
            parts = []
            if cv.get("loc"):
                parts.append(cv["loc"])
            if cv.get("colo"):
                parts.append(f"colo={cv['colo']}")
            extras = []
            if cv.get("warp") and cv["warp"] != "off":
                extras.append(f"warp={cv['warp']}")
            if cv.get("gateway") and cv["gateway"] != "off":
                extras.append(f"gateway={cv['gateway']}")
            line = " / ".join(parts) if parts else "-"
            if extras:
                line += "  [" + " ".join(extras) + "]"
            rows.append((L["cf_trace"], _paint("ok", line)))
        else:
            rows.append((L["cf_trace"], _show_result(cft)))

    if report.asn_type is not None:
        at = report.asn_type
        if at.value and isinstance(at.value, dict):
            av = at.value
            conn_type = av.get("type") or "unknown"
            isp = av.get("isp") or ""
            line = conn_type if not isp else f"{conn_type}  {isp}"
            rows.append((L["asn_type"], _paint(at.status, line)))
        else:
            rows.append((L["asn_type"], _show_result(at)))

    if report.spamhaus_drop is not None:
        sh = report.spamhaus_drop
        shv = sh.value if isinstance(sh.value, dict) else {}
        hits = shv.get("hits") or []
        if sh.status == "ok":
            rows.append((L["spamhaus"], _paint("ok", L["phrase_spamhaus_miss"])))
        elif sh.status == "error" and hits:
            first_hit = hits[0]
            line = f"{L['phrase_spamhaus_hit']} {first_hit}"
            rows.append((L["spamhaus"], _paint("error", line)))
            for extra in hits[1:3]:
                rows.append(("", _paint("error", f"{L['phrase_spamhaus_hit']} {extra}")))
        else:
            rows.append((L["spamhaus"], _show_result(sh)))

    if report.special_range is not None:
        sr = report.special_range
        if sr.value and isinstance(sr.value, dict):
            sv = sr.value
            label = sv.get("label") or sv.get("kind") or "-"
            if sv.get("is_special"):
                rows.append((L["special_range"], _paint("error", f"{label}  {_tag(L['phrase_special_use'])}")))
            else:
                rows.append((L["special_range"], _paint("ok", label)))
        else:
            rows.append((L["special_range"], _show_result(sr)))

    if report.network_info is not None:
        ni = report.network_info
        if ni.value and isinstance(ni.value, dict):
            nv = ni.value
            asns = ", ".join(nv.get("asns") or []) or "-"
            rows.append((L["prefix_asn"], _paint(ni.status, f"{nv.get('prefix', '-')}  AS{asns}")))
        else:
            rows.append((L["prefix_asn"], _show_result(ni)))

    if report.rir is not None:
        rir = report.rir
        if rir.value and isinstance(rir.value, dict):
            rv = rir.value
            rows.append((L["rir"], _paint(rir.status, " / ".join(rv.get("rirs") or ["-"]))))
        else:
            rows.append((L["rir"], _show_result(rir)))

    if report.routing_status is not None:
        route = report.routing_status
        if route.value and isinstance(route.value, dict):
            rv = route.value
            vis = rv.get("visibility") or {}
            line = (
                f"{L['phrase_route_announced'] if rv.get('announced') else L['phrase_route_not_announced']}"
                f"  v4 {L['phrase_peers']} {vis.get('v4_seen', 0)}/{vis.get('v4_total', 0)}"
            )
            rows.append((L["routing_status"], _paint(route.status, line)))
        else:
            rows.append((L["routing_status"], _show_result(route)))

    if report.rpki is not None:
        rpki = report.rpki
        if rpki.value and isinstance(rpki.value, dict):
            status_text = rpki.value.get("status") or "-"
            rows.append((L["rpki"], _paint(rpki.status, status_text)))
        else:
            rows.append((L["rpki"], _show_result(rpki)))

    if report.purity_verdict:
        rows.append((L["purity_verdict"], report.purity_verdict))
    if report.purity_confidence:
        rows.append((L["purity_confidence"], report.purity_confidence))

    rows.append(("", ""))

    if report.anthropic is not None:
        ant = report.anthropic
        av = ant.value or {}
        endpoints = av.get("endpoints") or []
        if endpoints:
            first = True
            for ep in endpoints:
                host_port = f"{ep.get('host','?')}:{ep.get('port','?')}"
                if ep.get("reachable"):
                    status_code = ep.get("http_status") or "-"
                    if "tls_ms_min" in ep and "tls_ms_max" in ep and "tls_ms_med" in ep:
                        tls_part = (
                            f"TLS {ep['tls_ms_min']}/{ep['tls_ms_med']}/{ep['tls_ms_max']}ms"
                        )
                    else:
                        tls_ms = ep.get("tls_ms", "?")
                        tls_part = f"TLS {tls_ms}ms"
                    line = f"{host_port}  {tls_part}  HTTP {status_code}"
                    painted = _paint("ok", line)
                else:
                    line = f"{host_port}  ✗ {ep.get('error', L['phrase_unreachable'])}"
                    painted = _paint("error", line)
                if first:
                    rows.append((L["anthropic_endpoints"], painted))
                    first = False
                else:
                    rows.append(("", painted))
        else:
            rows.append((L["anthropic_endpoints"], _show_result(ant, fallback=L["phrase_not_tested"])))

    rows.append(("", ""))

    if report.cli_timezone and report.cli_timezone.value:
        cli_value = report.cli_timezone.value
        rows.append(
            (
                L["cli_timezone"],
                _paint(
                    report.cli_timezone.status,
                    f"{cli_value.get('name', 'Unknown')}  ({_utc_string(cli_value.get('offset_seconds', 0))})",
                ),
            )
        )
    if report.timezone.value != "skipped":
        rows.append((L["timezone_match"], _paint(report.timezone.status, report.timezone.value or "-")))
    return rows


def _format_summary_banner(summary: str) -> str:
    if not summary:
        return ""
    if summary.startswith("✅"):
        return _paint("ok", summary)
    if summary.startswith("❌"):
        return _paint("error", summary)
    return _paint("warning", summary)


DIMENSION_LABEL_ZH = {
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "dns": "DNS",
    "tun": "TUN",
    "anthropic": "Anthropic",
}
DIMENSION_ICON = {"ok": "✓", "warn": "⚠️", "error": "❌", "skip": "—"}
DIMENSION_ORDER = ("ipv4", "ipv6", "dns", "tun", "anthropic")


def _format_dimension_banner(dimension_status: dict[str, str]) -> str:
    if not dimension_status:
        return ""
    parts: list[str] = []
    for key in DIMENSION_ORDER:
        if key not in dimension_status:
            continue
        status_val = dimension_status[key]
        icon = DIMENSION_ICON.get(status_val, "?")
        parts.append(f"{DIMENSION_LABEL_ZH.get(key, key)} {icon}")
    if not parts:
        return ""
    return "📊 " + " · ".join(parts)


def _format_ai_summary(report: DiagnosticReport, lang: str = "zh") -> list[str]:
    """Three-line AI-readable summary block: dimensions / actions / key facts."""
    if not report.dimension_status and not report.findings:
        return []

    from collections import Counter

    lines = ["", f"  🤖 AI 可读摘要"]

    if report.dimension_status:
        dims = " ".join(
            f"{k}={report.dimension_status[k]}"
            for k in DIMENSION_ORDER
            if k in report.dimension_status
        )
        lines.append(f"     维度: {dims}")

    action_counter: Counter[str] = Counter()
    for f in report.findings or []:
        action_counter[f.action_type or "investigate"] += 1
    if action_counter:
        priority = ["change-node", "change-proxy", "enable-ipv6-proxy", "fix-dns", "retry", "seek-help", "investigate", "ignore"]
        ordered = sorted(
            action_counter.items(),
            key=lambda kv: (priority.index(kv[0]) if kv[0] in priority else 99, kv[0]),
        )
        action_str = " · ".join(f"{name} ({count})" for name, count in ordered)
        lines.append(f"     动作: {action_str}")

    key_parts: list[str] = []
    pub = report.public_network
    if pub and isinstance(pub.value, dict):
        ip = pub.value.get("ip") or ""
        cc = (pub.value.get("country_code") or pub.value.get("country") or "").strip()
        isp = (pub.value.get("isp") or pub.value.get("org") or "").strip()
        if ip:
            key_parts.append(f"出口={ip}")
        if cc:
            key_parts.append(cc)
        if isp:
            key_parts.append(f"ISP={isp}")
    if report.purity_verdict:
        verdict = report.purity_verdict
        if report.purity_confidence:
            verdict = f"{verdict} {report.purity_confidence}"
        key_parts.append(f"purity={verdict}")
    if key_parts:
        lines.append("     关键: " + " / ".join(key_parts))

    return lines


def _format_findings(findings: list[Finding], limit: int = 3, lang: str = "zh") -> list[str]:
    if not findings:
        return []
    labels = _labels_for(lang)
    lines = [f"  {C.BOLD}{labels['findings_header']}{C.RESET}"]
    severity_icon = {"critical": "❌", "error": "⚠️ ", "warning": "⚠️ ", "info": "ℹ️ "}
    severity_status = {"critical": "error", "error": "error", "warning": "warning", "info": "ok"}
    expected_prefix = labels.get("expected_side_effect_prefix", "")
    for idx, f in enumerate(findings[:limit], start=1):
        if f.is_expected:
            icon = "ℹ️ "
            status_for_color = "ok"
            title = f"{expected_prefix}{f.title}"
        else:
            icon = severity_icon.get(f.severity, "·")
            status_for_color = severity_status.get(f.severity, "warning")
            title = f.title
        lines.append(f"   {idx}. {_paint(status_for_color, title)} {icon}")
        lines.append(f"      → {f.advice}")
    return lines


def render_table(report: DiagnosticReport, verbose: bool = False, lang: str = "zh") -> str:
    labels = _labels_for(lang)
    rows = _table_rows(report, lang)
    while rows and rows[0] == ("", ""):
        rows.pop(0)
    while rows and rows[-1] == ("", ""):
        rows.pop()
    left_width = 18
    right_width = 54
    output: list[str] = []
    output.append(
        f"  {C.BOLD}{labels['title']}{C.RESET}  "
        f"{C.GRAY}({report.metadata.get('platform', '-')} / Python {report.metadata.get('python', '-')}){C.RESET}"
    )
    banner = _format_summary_banner(report.summary)
    if banner:
        output.append(f"  {banner}")
    dim_banner = _format_dimension_banner(report.dimension_status)
    if dim_banner:
        output.append(f"  {dim_banner}")
    output.append("")
    output.append(f"  ╔{'═' * (left_width + 2)}╤{'═' * (right_width + 2)}╗")
    prev_separator = False
    for label, value in rows:
        if label == "" and value == "":
            if prev_separator:
                continue
            output.append(f"  ╠{'═' * (left_width + 2)}╪{'═' * (right_width + 2)}╣")
            prev_separator = True
            continue
        prev_separator = False
        left_padding = " " * max(0, left_width - _display_length(label))
        right_padding = " " * max(0, right_width - _display_length(value))
        output.append(f"  ║ {label}{left_padding} │ {value}{right_padding} ║")
    output.append(f"  ╚{'═' * (left_width + 2)}╧{'═' * (right_width + 2)}╝")

    finding_lines = _format_findings(report.findings, lang=lang)
    if finding_lines:
        output.append("")
        output.extend(finding_lines)

    ai_lines = _format_ai_summary(report, lang=lang)
    if ai_lines:
        output.extend(ai_lines)

    xv = cross_verify_urls(_public_ip_of(report))
    if xv:
        output.append("")
        output.append(f"  💡 {labels['cross_verify_header']}")
        output.append(f"     {labels['cross_verify_hint']}")
        for name, url in xv.items():
            output.append(f"     - {name}: {url}")

    if verbose:
        verbose_lines: list[str] = []
        for section_name, result in report.local.items():
            if result.error:
                verbose_lines.append(f"- local.{section_name} [{result.source}]: {result.error}")
        if report.public_network.error:
            verbose_lines.append(
                f"- public_network [{report.public_network.source}]: {report.public_network.error}"
            )
        if report.public_network.details.get("attempts"):
            for provider, error in report.public_network.details["attempts"].items():
                verbose_lines.append(f"  provider.{provider}: {error}")
        for section_name, result in report.reputation.items():
            if result.error:
                verbose_lines.append(f"- reputation.{section_name} [{result.source}]: {result.error}")
        if report.cli_timezone and report.cli_timezone.error:
            verbose_lines.append(f"- cli_timezone [{report.cli_timezone.source}]: {report.cli_timezone.error}")
        if report.timezone.error:
            verbose_lines.append(f"- timezone [{report.timezone.source}]: {report.timezone.error}")
        if report.system_proxy and report.system_proxy.error:
            verbose_lines.append(f"- system_proxy [{report.system_proxy.source}]: {report.system_proxy.error}")
        if report.tun_mode and report.tun_mode.error:
            verbose_lines.append(f"- tun_mode [{report.tun_mode.source}]: {report.tun_mode.error}")
        if report.default_route and report.default_route.error:
            verbose_lines.append(f"- default_route [{report.default_route.source}]: {report.default_route.error}")
        if report.gateway_mac and report.gateway_mac.error:
            verbose_lines.append(f"- gateway_mac [{report.gateway_mac.source}]: {report.gateway_mac.error}")
        if report.system_locale and report.system_locale.error:
            verbose_lines.append(f"- system_locale [{report.system_locale.source}]: {report.system_locale.error}")
        if report.dns_pollution and report.dns_pollution.error:
            verbose_lines.append(f"- dns_pollution [{report.dns_pollution.source}]: {report.dns_pollution.error}")
        if report.anthropic and report.anthropic.error:
            verbose_lines.append(f"- anthropic [{report.anthropic.source}]: {report.anthropic.error}")
        if report.dual_stack and report.dual_stack.error:
            verbose_lines.append(f"- dual_stack [{report.dual_stack.source}]: {report.dual_stack.error}")
        if report.proxy_effective and report.proxy_effective.error:
            verbose_lines.append(f"- proxy_effective [{report.proxy_effective.source}]: {report.proxy_effective.error}")
        if report.cf_trace and report.cf_trace.error:
            verbose_lines.append(f"- cf_trace [{report.cf_trace.source}]: {report.cf_trace.error}")
        if report.asn_type and report.asn_type.error:
            verbose_lines.append(f"- asn_type [{report.asn_type.source}]: {report.asn_type.error}")
        if report.spamhaus_drop and report.spamhaus_drop.error:
            verbose_lines.append(f"- spamhaus_drop [{report.spamhaus_drop.source}]: {report.spamhaus_drop.error}")
        if report.special_range and report.special_range.error:
            verbose_lines.append(f"- special_range [{report.special_range.source}]: {report.special_range.error}")
        if report.network_info and report.network_info.error:
            verbose_lines.append(f"- network_info [{report.network_info.source}]: {report.network_info.error}")
        if report.rir and report.rir.error:
            verbose_lines.append(f"- rir [{report.rir.source}]: {report.rir.error}")
        if report.routing_status and report.routing_status.error:
            verbose_lines.append(f"- routing_status [{report.routing_status.source}]: {report.routing_status.error}")
        if report.rpki and report.rpki.error:
            verbose_lines.append(f"- rpki [{report.rpki.source}]: {report.rpki.error}")
        if verbose_lines:
            output.append("")
            output.append("调试信息:")
            output.extend(verbose_lines)

    return "\n".join(output)
