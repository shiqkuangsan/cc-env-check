from __future__ import annotations

import datetime as dt
import json
import os
import sys

from .collectors import describe_dns_server
from .models import CheckResult, DiagnosticReport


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


def _show_result(result: CheckResult, fallback: str = "-") -> str:
    if result.status == "error":
        return _paint("error", result.error or fallback)
    if result.error and result.value in (None, "", []):
        return _paint(result.status, result.error)
    if result.value in (None, "", []):
        return _paint(result.status, fallback)
    if isinstance(result.value, str):
        return _paint(result.status, result.value)
    return _paint(result.status, str(result.value))


def _table_rows(report: DiagnosticReport) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    rows.append(("局域网 IP", _show_result(report.local["lan_ip"])))
    rows.append(("IPv6 地址", _show_result(report.local["ipv6"])))

    dns_result = report.local["dns_servers"]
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

    rows.append(("", ""))

    public_result = report.public_network
    if public_result.status == "ok":
        value = public_result.value
        rows.append(("公网 IP", _paint(public_result.status, value.get("ip", "-"))))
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
    else:
        rows.append(("公网请求", _show_result(public_result)))

    rows.append(("", ""))

    proxy_env_result = report.local["proxy_envs"]
    if proxy_env_result.value:
        for key, value in proxy_env_result.value.items():
            rows.append((key, _paint("warning", value)))
    else:
        rows.append(("环境变量代理", _paint("ok", "未设置")))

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
    rows.append(("时区一致性", _paint(report.timezone.status, report.timezone.value or "-")))
    return rows


def render_table(report: DiagnosticReport, verbose: bool = False) -> str:
    rows = _table_rows(report)
    left_width = 18
    right_width = 54
    output: list[str] = []
    output.append(
        f"  {C.BOLD}IP & 环境检测工具{C.RESET}  "
        f"{C.GRAY}({report.metadata.get('platform', '-')} / Python {report.metadata.get('python', '-')}){C.RESET}"
    )
    output.append("")
    output.append(f"  ╔{'═' * (left_width + 2)}╤{'═' * (right_width + 2)}╗")
    for index, (label, value) in enumerate(rows):
        if label == "" and value == "":
            output.append(f"  ╠{'═' * (left_width + 2)}╪{'═' * (right_width + 2)}╣")
            continue
        left_padding = " " * max(0, left_width - _display_length(label))
        right_padding = " " * max(0, right_width - _display_length(value))
        output.append(f"  ║ {label}{left_padding} │ {value}{right_padding} ║")
    output.append(f"  ╚{'═' * (left_width + 2)}╧{'═' * (right_width + 2)}╝")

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
        if verbose_lines:
            output.append("")
            output.append("调试信息:")
            output.extend(verbose_lines)

    return "\n".join(output)
