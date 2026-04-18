from __future__ import annotations

import datetime as dt
import ipaddress
import os
import platform
import socket
import subprocess
from typing import Callable

from .const import KNOWN_DNS
from .models import CheckResult

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None


def describe_dns_server(ip: str) -> str:
    if ip in KNOWN_DNS:
        return f"{ip}  {KNOWN_DNS[ip]}"
    try:
        if ipaddress.ip_address(ip).is_private:
            return f"{ip}  局域网路由器"
    except ValueError:
        pass
    return ip


def collect_lan_ip() -> CheckResult:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        value = sock.getsockname()[0]
        sock.close()
        return CheckResult(status="ok", value=value, source="socket")
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="error", source="socket", error=str(exc))


def collect_ipv6() -> CheckResult:
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.connect(("2001:4860:4860::8888", 80))
        value = sock.getsockname()[0]
        sock.close()
        if value and value not in {"", "::"}:
            return CheckResult(status="ok", value=value, source="socket")
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="warning", value="已禁用", source="socket", error=str(exc))
    return CheckResult(status="warning", value="已禁用", source="socket")


def _run_command(runner, args: list[str], timeout: int = 5) -> tuple[int, str, str]:
    completed = runner(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return completed.returncode, completed.stdout, completed.stderr


def _parse_macos_dns(runner) -> tuple[list[str], str | None]:
    code, stdout, stderr = _run_command(runner, ["scutil", "--dns"], timeout=3)
    if code != 0:
        return [], stderr.strip() or "scutil --dns failed"
    servers: list[str] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line.startswith("nameserver["):
            ip = line.split(":", 1)[1].strip()
            if ip and ip not in seen:
                seen.add(ip)
                servers.append(ip)
    return servers, None


def _parse_windows_dns(runner) -> tuple[list[str], str | None]:
    code, stdout, stderr = _run_command(
        runner,
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4 | "
            "Select-Object -ExpandProperty ServerAddresses",
        ],
        timeout=5,
    )
    if code != 0:
        return [], stderr.strip() or "PowerShell DNS lookup failed"
    seen: set[str] = set()
    servers: list[str] = []
    for line in stdout.splitlines():
        ip = line.strip()
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            servers.append(ip)
    return servers, None


def _parse_linux_dns(runner) -> tuple[list[str], str | None]:
    try:
        code, stdout, stderr = _run_command(runner, ["resolvectl", "dns"], timeout=3)
        if code == 0:
            seen: set[str] = set()
            servers: list[str] = []
            for line in stdout.splitlines():
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                for chunk in parts[1].split():
                    try:
                        ipaddress.ip_address(chunk.strip())
                    except ValueError:
                        continue
                    if chunk not in seen:
                        seen.add(chunk)
                        servers.append(chunk)
            if servers:
                return servers, None
    except FileNotFoundError:
        pass
    except Exception as exc:  # noqa: BLE001
        return [], str(exc)

    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            seen: set[str] = set()
            servers: list[str] = []
            for raw_line in handle:
                line = raw_line.strip()
                if not line.startswith("nameserver"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                ip = parts[1]
                if ip not in seen:
                    seen.add(ip)
                    servers.append(ip)
            if servers:
                return servers, None
    except Exception as exc:  # noqa: BLE001
        return [], str(exc)

    return [], "no DNS servers detected"


def collect_dns_servers(platform_name: str | None = None, runner=None) -> CheckResult:
    platform_name = platform_name or platform.system()
    runner = runner or subprocess.run
    attempts: dict[str, str] = {}

    if platform_name == "Darwin":
        servers, error = _parse_macos_dns(runner)
        if servers:
            return CheckResult(status="ok", value=servers, source="scutil")
        if error:
            attempts["scutil"] = error
        servers, error = _parse_linux_dns(runner)
        if servers:
            return CheckResult(status="ok", value=servers, source="resolv.conf")
        if error:
            attempts["resolv.conf"] = error
    elif platform_name == "Windows":
        servers, error = _parse_windows_dns(runner)
        if servers:
            return CheckResult(status="ok", value=servers, source="powershell")
        if error:
            attempts["powershell"] = error
    else:
        servers, error = _parse_linux_dns(runner)
        if servers:
            return CheckResult(status="ok", value=servers, source="linux")
        if error:
            attempts["linux"] = error

    return CheckResult(
        status="error",
        source=platform_name,
        error="; ".join(f"{name}: {error}" for name, error in attempts.items()) or "DNS lookup failed",
        details={"attempts": attempts},
    )


def collect_proxy_envs(env: dict[str, str] | None = None) -> CheckResult:
    env = env or dict(os.environ)
    proxies: dict[str, str] = {}
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]:
        value = env.get(key)
        canonical_key = key.upper()
        if not value or canonical_key in proxies:
            continue
        proxies[canonical_key] = value
    return CheckResult(status="ok", value=proxies, source="env")


def collect_cli_timezone(
    env: dict[str, str] | None = None,
    platform_name: str | None = None,
    runner=None,
) -> CheckResult:
    env = env or dict(os.environ)
    platform_name = platform_name or platform.system()
    runner = runner or subprocess.run
    now = dt.datetime.now().astimezone()
    offset = now.utcoffset() or dt.timedelta()

    tz_env = env.get("TZ", "")
    if tz_env:
        return CheckResult(
            status="ok",
            source="env",
            value={
                "name": tz_env,
                "is_iana": True,
                "offset_seconds": int(offset.total_seconds()),
            },
        )

    if platform_name == "Windows":
        try:
            code, stdout, stderr = _run_command(
                runner,
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "[System.TimeZoneInfo]::Local.Id",
                ],
                timeout=3,
            )
            if code == 0 and stdout.strip():
                return CheckResult(
                    status="ok",
                    source="powershell",
                    value={
                        "name": stdout.strip(),
                        "is_iana": False,
                        "offset_seconds": int(offset.total_seconds()),
                    },
                )
            return CheckResult(
                status="warning",
                source="powershell",
                error=stderr.strip() or "timezone lookup failed",
                value={
                    "name": now.tzname() or "Unknown",
                    "is_iana": False,
                    "offset_seconds": int(offset.total_seconds()),
                },
            )
        except Exception as exc:  # noqa: BLE001
            return CheckResult(
                status="warning",
                source="powershell",
                error=str(exc),
                value={
                    "name": now.tzname() or "Unknown",
                    "is_iana": False,
                    "offset_seconds": int(offset.total_seconds()),
                },
            )

    return CheckResult(
        status="ok",
        source="system",
        value={
            "name": now.tzname() or "Unknown",
            "is_iana": False,
            "offset_seconds": int(offset.total_seconds()),
        },
    )


def timezone_offset_from_name(name: str | None) -> dt.timedelta | None:
    if not name or ZoneInfo is None:
        return None
    try:
        offset = dt.datetime.now(ZoneInfo(name)).utcoffset()
    except Exception:  # noqa: BLE001
        return None
    return offset


def compare_timezones(
    cli_tz_name: str,
    cli_offset: dt.timedelta,
    cli_is_iana: bool,
    public_tz_name: str | None,
    public_offset: dt.timedelta | None,
) -> CheckResult:
    if not public_tz_name:
        return CheckResult(
            status="warning",
            source="comparison",
            value="public_timezone_unavailable",
            error="public timezone unavailable",
        )

    if cli_is_iana:
        if cli_tz_name == public_tz_name:
            return CheckResult(status="ok", source="comparison", value="match")
        return CheckResult(
            status="error",
            source="comparison",
            value="name_mismatch",
            error=f"{cli_tz_name} != {public_tz_name}",
        )

    if public_offset is None:
        return CheckResult(
            status="warning",
            source="comparison",
            value="unknown",
            error="public timezone offset unavailable",
        )

    if cli_offset == public_offset:
        return CheckResult(status="warning", source="comparison", value="offset_only_match")

    return CheckResult(
        status="error",
        source="comparison",
        value="offset_mismatch",
        error=f"{cli_offset} != {public_offset}",
    )
