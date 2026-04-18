from __future__ import annotations

import datetime as dt
import json
import os
import sys

from .collectors import describe_dns_server
from .models import CheckResult, DiagnosticReport, Finding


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
    if report.dns_pollution is not None:
        payload["dns_pollution"] = report.dns_pollution.to_dict()
    if report.anthropic is not None:
        payload["anthropic"] = report.anthropic.to_dict()
    if report.dual_stack is not None:
        payload["dual_stack"] = report.dual_stack.to_dict()
    if report.proxy_effective is not None:
        payload["proxy_effective"] = report.proxy_effective.to_dict()
    if report.findings:
        payload["findings"] = [f.to_dict() for f in report.findings]
    if report.summary:
        payload["summary"] = report.summary
    return payload


def render_json(report: DiagnosticReport) -> str:
    return json.dumps(build_json_payload(report), ensure_ascii=False, indent=2)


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


def _ipv6_hint(ipv6_result: CheckResult, proxy_envs: dict) -> str:
    if ipv6_result.status == "ok":
        if proxy_envs:
            return _tag("IPv4 走代理但 IPv6 可能裸奔")
        return _tag("已启用")
    return _tag("防裸奔")


def _public_ip_hint(proxy_checked: bool, proxy_envs: dict, system_proxy: CheckResult | None) -> str:
    if not proxy_checked:
        return ""
    if proxy_envs or (system_proxy and system_proxy.status == "ok" and system_proxy.value and system_proxy.value.get("enabled")):
        return _tag("已使用代理")
    return _tag("未使用代理")


def _table_rows(report: DiagnosticReport) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if report.local.get("lan_ip"):
        rows.append(("局域网 IP", _show_result(report.local["lan_ip"])))
    if report.local.get("ipv6"):
        ipv6 = report.local["ipv6"]
        proxy_envs = (report.local.get("proxy_envs") or CheckResult(status="ok", value={})).value or {}
        rows.append((
            "IPv6 地址",
            f"{_show_result(ipv6)}  {_ipv6_hint(ipv6, proxy_envs)}",
        ))

    dns_result = report.local.get("dns_servers")
    if dns_result:
        if dns_result.status == "ok":
            servers = [describe_dns_server(server) for server in dns_result.value]
            if servers:
                rows.append(("DNS 服务器", _paint(dns_result.status, servers[0])))
                for item in servers[1:]:
                    rows.append(("", _paint(dns_result.status, item)))
            else:
                rows.append(("DNS 服务器", _show_result(dns_result)))
        else:
            rows.append(("DNS 服务器", _show_result(dns_result)))

    if report.dns_pollution is not None:
        pol = report.dns_pollution
        if pol.status == "ok":
            rows.append(("DNS 污染检测", _paint("ok", "本地与 DoH 结果一致")))
        elif pol.status == "error":
            rows.append(("DNS 污染检测", _paint("error", f"不一致 {_tag('疑似被污染')}")))
        elif pol.details.get("reason") == "local_stub_mismatch":
            rows.append((
                "DNS 污染检测",
                _paint("warning", f"本地 stub 与 DoH 不同  {_tag('dnsmasq / fake-ip / TUN 可能导致')}"),
            ))
        else:
            rows.append(("DNS 污染检测", _show_result(pol, fallback="无法判断")))

    rows.append(("", ""))

    proxy_envs_value = (report.local.get("proxy_envs") or CheckResult(status="ok", value={})).value or {}
    proxy_checked = "proxy_envs" in report.local or report.system_proxy is not None
    public_result = report.public_network
    if public_result.status == "ok":
        value = public_result.value or {}
        proxy_hint = _public_ip_hint(proxy_checked, proxy_envs_value, report.system_proxy)
        ip_line = value.get("ip", "-")
        if proxy_hint:
            ip_line += "  " + proxy_hint
        rows.append(("公网 IP", _paint(public_result.status, ip_line)))
        rows.append(
            (
                "国家 / 省份",
                _paint(
                    public_result.status,
                    f"{value.get('country', '-')} / {value.get('region', '-')}",
                ),
            )
        )
        rows.append(("城市", _paint(public_result.status, value.get("city", "-"))))
        rows.append(("ISP(互联网服务商)", _paint(public_result.status, value.get("isp", "-"))))
        rows.append(("组织", _paint(public_result.status, value.get("org", "-"))))
        rows.append(("所处时区", _paint(public_result.status, value.get("timezone", "-"))))
        rows.append(("公网数据源", value.get("source", public_result.source) or public_result.source))
    elif public_result.status == "error":
        rows.append(("公网请求", _show_result(public_result)))

    if report.dual_stack is not None:
        ds = report.dual_stack
        dsv = ds.value if isinstance(ds.value, dict) else {}
        v4 = dsv.get("v4") or {}
        v6 = dsv.get("v6") or {}
        if ds.status == "ok":
            rows.append((
                "双栈对比",
                _paint("ok", f"v4 {v4.get('country','?')} | v6 {v6.get('country','?')}"),
            ))
        elif ds.status == "error":
            rows.append((
                "双栈对比",
                _paint("error", f"v4={v4.get('country','?')} ≠ v6={v6.get('country','?')}"),
            ))
        else:
            v4_label = v4.get("country", "无") if v4 else ("失败" if dsv.get("v4_error") else "无")
            v6_label = v6.get("country", "无") if v6 else ("无 IPv6" if dsv.get("v6_error") else "无")
            rows.append((
                "双栈对比",
                _paint("warning", f"v4={v4_label} | v6={v6_label}"),
            ))

    rows.append(("", ""))

    if "proxy_envs" in report.local:
        if proxy_envs_value:
            for key, value in proxy_envs_value.items():
                rows.append((key, _paint("warning", value)))
        else:
            rows.append(("环境变量代理", _paint("ok", "未设置")))

    if report.system_proxy is not None:
        sp = report.system_proxy
        if sp.status == "ok":
            spv = sp.value or {}
            if spv.get("enabled"):
                proxies = spv.get("proxies") or {}
                summary = ", ".join(f"{k}={v}" for k, v in proxies.items()) or "已开启"
                rows.append(("系统代理", _paint("warning", summary)))
            else:
                rows.append(("系统代理", _paint("ok", "未开启")))
        else:
            rows.append(("系统代理", _show_result(sp, fallback="未知")))

    if report.tun_mode is not None:
        tun = report.tun_mode
        if tun.status == "ok":
            tunv = tun.value or {}
            if tunv.get("detected"):
                interfaces = ", ".join(tunv.get("interfaces") or [])
                detail = interfaces or "已检测到"
                rows.append(("TUN 模式", _paint("warning", f"{detail}  {_tag('可能接管直连探测')}")))
            else:
                rows.append(("TUN 模式", _paint("ok", "未检测到")))
        else:
            rows.append(("TUN 模式", _show_result(tun, fallback="未知")))

    if report.proxy_effective is not None:
        pe = report.proxy_effective
        pev = pe.value if isinstance(pe.value, dict) else {}
        if pe.status == "ok":
            rows.append((
                "代理生效验证",
                _paint("ok", f"代理 {pev.get('proxied_ip','-')} ≠ 直连 {pev.get('direct_ip','-')}"),
            ))
        elif pe.status == "error":
            rows.append((
                "代理生效验证",
                _paint("error", f"代理 = 直连 {pev.get('direct_ip','-')}  {_tag('env 代理可能被旁路')}"),
            ))
        else:
            if pe.details.get("reason") == "tun_intercept":
                rows.append((
                    "代理生效验证",
                    _paint("warning", f"直连探测被 TUN 接管  {_tag('结果不具判定力')}"),
                ))
            else:
                rows.append((
                    "代理生效验证",
                    _paint("warning", f"直连探测失败  {_tag('可能被系统代理 / tun 拦截')}"),
                ))

    risk_result = report.reputation.get("risk")
    if risk_result:
        if risk_result.value:
            value = risk_result.value
            proxy_flag = "是" if value.get("proxy") else "否"
            risk_line = f"{value.get('risk_score', '-')}/100 {value.get('risk_level', '-')}"
            if value.get("type"):
                risk_line += f"  类型 {value['type']}"
            risk_line += f"  代理 {proxy_flag}"
            rows.append(("IP 风险查询", _paint(risk_result.status, risk_line)))
        else:
            rows.append(("IP 风险查询", _show_result(risk_result)))

    abuse_result = report.reputation.get("abuse")
    if abuse_result:
        if abuse_result.value:
            value = abuse_result.value
            if not value.get("appears"):
                rows.append(("垃圾滥用记录", _paint("ok", "未收录  低风险 ✓")))
            else:
                summary = (
                    f"{value.get('confidence', 0):.1f}/100  举报 {value.get('frequency', 0)} 次"
                )
                rows.append(("垃圾滥用记录", _paint(abuse_result.status, summary)))
                if value.get("last_seen"):
                    rows.append(("", _paint(abuse_result.status, f"最近举报 {value['last_seen']}")))
        else:
            rows.append(("垃圾滥用记录", _show_result(abuse_result)))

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
                    tls_ms = ep.get("tls_ms", "?")
                    status_code = ep.get("http_status") or "-"
                    line = f"{host_port}  TLS {tls_ms}ms  HTTP {status_code}"
                    painted = _paint("ok", line)
                else:
                    line = f"{host_port}  ✗ {ep.get('error','不可达')}"
                    painted = _paint("error", line)
                if first:
                    rows.append(("Anthropic 端点", painted))
                    first = False
                else:
                    rows.append(("", painted))
        else:
            rows.append(("Anthropic 端点", _show_result(ant, fallback="未测")))

    rows.append(("", ""))

    if report.cli_timezone and report.cli_timezone.value:
        cli_value = report.cli_timezone.value
        rows.append(
            (
                "CLI 时区",
                _paint(
                    report.cli_timezone.status,
                    f"{cli_value.get('name', 'Unknown')}  ({_utc_string(cli_value.get('offset_seconds', 0))})",
                ),
            )
        )
    if report.timezone.value != "skipped":
        rows.append(("时区一致性", _paint(report.timezone.status, report.timezone.value or "-")))
    return rows


def _format_summary_banner(summary: str) -> str:
    if not summary:
        return ""
    if summary.startswith("✅"):
        return _paint("ok", summary)
    if summary.startswith("❌"):
        return _paint("error", summary)
    return _paint("warning", summary)


def _format_findings(findings: list[Finding], limit: int = 3) -> list[str]:
    if not findings:
        return []
    lines = [f"  {C.BOLD}⚑ 优先处理建议{C.RESET}"]
    severity_icon = {"critical": "❌", "error": "⚠️ ", "warning": "⚠️ ", "info": "ℹ️ "}
    severity_status = {"critical": "error", "error": "error", "warning": "warning", "info": "ok"}
    for idx, f in enumerate(findings[:limit], start=1):
        icon = severity_icon.get(f.severity, "·")
        status_for_color = severity_status.get(f.severity, "warning")
        lines.append(f"   {idx}. {_paint(status_for_color, f.title)} {icon}")
        lines.append(f"      → {f.advice}")
    return lines


def render_table(report: DiagnosticReport, verbose: bool = False) -> str:
    rows = _table_rows(report)
    while rows and rows[0] == ("", ""):
        rows.pop(0)
    while rows and rows[-1] == ("", ""):
        rows.pop()
    left_width = 18
    right_width = 54
    output: list[str] = []
    output.append(
        f"  {C.BOLD}IP & 环境检测工具{C.RESET}  "
        f"{C.GRAY}({report.metadata.get('platform', '-')} / Python {report.metadata.get('python', '-')}){C.RESET}"
    )
    banner = _format_summary_banner(report.summary)
    if banner:
        output.append(f"  {banner}")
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

    finding_lines = _format_findings(report.findings)
    if finding_lines:
        output.append("")
        output.extend(finding_lines)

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
        if report.dns_pollution and report.dns_pollution.error:
            verbose_lines.append(f"- dns_pollution [{report.dns_pollution.source}]: {report.dns_pollution.error}")
        if report.anthropic and report.anthropic.error:
            verbose_lines.append(f"- anthropic [{report.anthropic.source}]: {report.anthropic.error}")
        if report.dual_stack and report.dual_stack.error:
            verbose_lines.append(f"- dual_stack [{report.dual_stack.source}]: {report.dual_stack.error}")
        if report.proxy_effective and report.proxy_effective.error:
            verbose_lines.append(f"- proxy_effective [{report.proxy_effective.source}]: {report.proxy_effective.error}")
        if verbose_lines:
            output.append("")
            output.append("调试信息:")
            output.extend(verbose_lines)

    return "\n".join(output)
