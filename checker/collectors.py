from __future__ import annotations

import datetime as dt
import ipaddress
import os
import platform
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from typing import Callable

from . import doh
from .const import KNOWN_DNS
from .models import CheckResult

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None


def describe_dns_server(ip: str) -> str:
    if ip in {"127.0.0.1", "::1"}:
        return f"{ip}  localhost / 本地 stub"
    if ip in KNOWN_DNS:
        return f"{ip}  {KNOWN_DNS[ip]}"
    try:
        if ipaddress.ip_address(ip).is_private:
            return f"{ip}  局域网路由器"
    except ValueError:
        pass
    return ip


FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
INTERFACE_SKIP_PREFIXES = (
    "utun",
    "gif",
    "stf",
    "awdl",
    "llw",
    "lo",
    "anpi",
    "bridge",
    "tap",
    "tun",
    "docker",
    "veth",
    "vmnet",
)


def _is_usable_lan_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr.version == 4 and addr in FAKE_IP_NET:
        return False
    return True


def _enumerate_physical_ipv4(platform_name: str, runner) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if platform_name == "Darwin":
        try:
            code, stdout, _ = _run_command(runner, ["ifconfig"], timeout=3)
        except Exception:
            return pairs
        if code != 0:
            return pairs
        current: str | None = None
        for raw in stdout.splitlines():
            if raw and not raw.startswith((" ", "\t")):
                name = raw.split(":", 1)[0].strip()
                current = name or None
                continue
            line = raw.strip()
            if current and line.startswith("inet ") and "inet6" not in line:
                parts = line.split()
                if len(parts) >= 2:
                    pairs.append((current, parts[1]))
    elif platform_name == "Windows":
        try:
            code, stdout, _ = _run_command(
                runner,
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-NetIPAddress -AddressFamily IPv4 | "
                    "ForEach-Object { \"$($_.InterfaceAlias)|$($_.IPAddress)\" }",
                ],
                timeout=5,
            )
        except Exception:
            return pairs
        if code != 0:
            return pairs
        for line in stdout.splitlines():
            line = line.strip()
            if "|" not in line:
                continue
            name, _, ip = line.partition("|")
            pairs.append((name.strip(), ip.strip()))
    else:
        try:
            code, stdout, _ = _run_command(runner, ["ip", "-4", "-o", "addr"], timeout=3)
        except Exception:
            return pairs
        if code != 0:
            return pairs
        for raw in stdout.splitlines():
            parts = raw.split()
            if len(parts) < 4:
                continue
            name = parts[1]
            ip_cidr = parts[3]
            ip = ip_cidr.split("/", 1)[0]
            pairs.append((name, ip))
    return pairs


def _select_physical_lan_ip(platform_name: str, runner) -> tuple[str, str] | None:
    for name, ip in _enumerate_physical_ipv4(platform_name, runner):
        if any(name.startswith(prefix) for prefix in INTERFACE_SKIP_PREFIXES):
            continue
        if _is_usable_lan_ip(ip):
            return name, ip
    return None


def collect_lan_ip(platform_name: str | None = None, runner=None) -> CheckResult:
    platform_name = platform_name or platform.system()
    runner = runner or subprocess.run
    socket_ip: str | None = None
    socket_error: str | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        socket_ip = sock.getsockname()[0]
        sock.close()
    except Exception as exc:  # noqa: BLE001
        socket_error = str(exc)

    if socket_ip and _is_usable_lan_ip(socket_ip):
        return CheckResult(status="ok", value=socket_ip, source="socket")

    picked = _select_physical_lan_ip(platform_name, runner)
    if picked:
        name, ip = picked
        details = {"interface": name}
        if socket_ip:
            details["socket_ip"] = socket_ip
            details["reason"] = "socket returned TUN/fake-ip"
        return CheckResult(
            status="ok",
            value=ip,
            source=f"interface:{name}",
            details=details,
        )

    if socket_ip:
        return CheckResult(
            status="warning",
            value=socket_ip,
            source="socket",
            error="socket returned TUN/fake-ip and no usable physical interface found",
        )
    return CheckResult(status="error", source="socket", error=socket_error or "lan ip lookup failed")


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


def collect_system_proxy(platform_name: str | None = None, runner=None) -> CheckResult:
    platform_name = platform_name or platform.system()
    runner = runner or subprocess.run

    if platform_name == "Darwin":
        try:
            code, stdout, stderr = _run_command(runner, ["scutil", "--proxy"], timeout=3)
        except Exception as exc:
            return CheckResult(status="warning", source="scutil", error=str(exc))
        if code != 0:
            return CheckResult(
                status="warning",
                source="scutil",
                error=stderr.strip() or "scutil --proxy failed",
            )
        proxies: dict[str, str] = {}
        enabled = False
        lines = stdout.splitlines()
        section_enabled = {}
        section_host: dict[str, str] = {}
        section_port: dict[str, str] = {}
        for raw in lines:
            line = raw.strip()
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            for scheme in ("HTTP", "HTTPS", "SOCKS"):
                if key == f"{scheme}Enable":
                    section_enabled[scheme] = value == "1"
                elif key == f"{scheme}Proxy":
                    section_host[scheme] = value
                elif key == f"{scheme}Port":
                    section_port[scheme] = value
        for scheme, on in section_enabled.items():
            if on and section_host.get(scheme):
                enabled = True
                host = section_host[scheme]
                port = section_port.get(scheme, "")
                proxies[scheme] = f"{host}:{port}" if port else host
        return CheckResult(
            status="ok",
            source="scutil",
            value={"enabled": enabled, "proxies": proxies},
        )

    if platform_name == "Windows":
        try:
            code, stdout, stderr = _run_command(
                runner,
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "$s=Get-ItemProperty -Path "
                    "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';"
                    "Write-Output ($s.ProxyEnable); Write-Output ($s.ProxyServer)",
                ],
                timeout=5,
            )
        except Exception as exc:
            return CheckResult(status="warning", source="powershell", error=str(exc))
        if code != 0:
            return CheckResult(
                status="warning",
                source="powershell",
                error=stderr.strip() or "powershell proxy lookup failed",
            )
        lines = [line.strip() for line in stdout.splitlines() if line.strip()]
        enable_flag = lines[0] if lines else "0"
        server = lines[1] if len(lines) > 1 else ""
        enabled = enable_flag == "1" and bool(server)
        proxies: dict[str, str] = {}
        if enabled:
            proxies["HTTP"] = server
        return CheckResult(
            status="ok",
            source="powershell",
            value={"enabled": enabled, "proxies": proxies},
        )

    return CheckResult(
        status="warning",
        source=platform_name,
        value={"enabled": False, "proxies": {}},
        error="system proxy detection not implemented for this platform",
    )


def collect_tun_mode(platform_name: str | None = None, runner=None) -> CheckResult:
    platform_name = platform_name or platform.system()
    runner = runner or subprocess.run

    if platform_name == "Darwin":
        try:
            code, stdout, stderr = _run_command(runner, ["ifconfig", "-l"], timeout=3)
        except Exception as exc:
            return CheckResult(status="warning", source="ifconfig", error=str(exc))
        if code != 0:
            return CheckResult(
                status="warning",
                source="ifconfig",
                error=stderr.strip() or "ifconfig -l failed",
            )
        interfaces = sorted(name for name in stdout.split() if name.startswith("utun"))
        return CheckResult(
            status="ok",
            source="ifconfig",
            value={"detected": bool(interfaces), "interfaces": interfaces},
        )

    return CheckResult(
        status="warning",
        source=platform_name,
        value={"detected": False, "interfaces": []},
        error="tun detection not implemented for this platform",
    )


def collect_dns_pollution(
    hostname: str = "api.anthropic.com",
    timeout: int = 5,
    doh_resolver=None,
) -> CheckResult:
    doh_resolver = doh_resolver or doh.resolve
    local_error: str | None = None
    local_records: list[str] = []
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        seen: set[str] = set()
        for family, _, _, _, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = sockaddr[0]
            if ip and ip not in seen:
                seen.add(ip)
                local_records.append(ip)
    except Exception as exc:
        local_error = str(exc)

    remote_records: list[str] = []
    remote_error: str | None = None
    try:
        a_records = doh_resolver(hostname, "A", timeout=timeout)
        remote_records.extend(a_records)
    except Exception as exc:
        remote_error = str(exc)

    try:
        aaaa_records = doh_resolver(hostname, "AAAA", timeout=timeout)
        remote_records.extend(aaaa_records)
    except Exception:
        pass

    value = {
        "hostname": hostname,
        "local": local_records,
        "remote": remote_records,
    }

    if local_error and remote_error:
        return CheckResult(
            status="warning",
            source="dns-pollution",
            value=value,
            error=f"local: {local_error}; remote: {remote_error}",
        )
    if local_error:
        return CheckResult(
            status="warning",
            source="dns-pollution",
            value=value,
            error=f"local resolve failed: {local_error}",
        )
    if remote_error or not remote_records:
        return CheckResult(
            status="warning",
            source="dns-pollution",
            value=value,
            error=remote_error or "remote DoH returned no records",
        )

    local_set = {ip for ip in local_records}
    remote_set = {ip for ip in remote_records}
    if local_set & remote_set:
        return CheckResult(status="ok", source="dns-pollution", value=value)

    return CheckResult(
        status="error",
        source="dns-pollution",
        value=value,
        error="local DNS result disjoint from trusted DoH result",
    )


def _probe_endpoint(host: str, port: int, timeout: int) -> dict:
    start = time.monotonic()
    result: dict = {"host": host, "port": port}
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        result["reachable"] = False
        result["error"] = f"resolve failed: {exc}"
        return result

    last_exc: Exception | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            tcp_ms = int((time.monotonic() - start) * 1000)
            context = ssl.create_default_context()
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_ms = int((time.monotonic() - start) * 1000)
                try:
                    request = (
                        f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
                        f"User-Agent: cc-env-check/probe\r\nConnection: close\r\n\r\n"
                    )
                    tls_sock.sendall(request.encode("ascii"))
                    data = tls_sock.recv(256)
                    status_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
                    parts = status_line.split(" ", 2)
                    http_status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
                except Exception as exc:
                    http_status = None
                    result["http_error"] = str(exc)
            result.update(
                {
                    "reachable": True,
                    "tcp_ms": tcp_ms,
                    "tls_ms": tls_ms,
                    "http_status": http_status,
                }
            )
            return result
        except Exception as exc:
            last_exc = exc
            continue
        finally:
            try:
                sock.close()
            except Exception:
                pass

    result["reachable"] = False
    result["error"] = str(last_exc) if last_exc else "no usable address"
    return result


def _aggregate_samples(samples: list[dict]) -> dict:
    if not samples:
        return {}
    reachable_samples = [s for s in samples if s.get("reachable")]
    base = reachable_samples[-1] if reachable_samples else samples[-1]
    aggregate = dict(base)
    aggregate["samples"] = len(samples)
    aggregate["reachable_count"] = len(reachable_samples)
    if reachable_samples:
        aggregate["reachable"] = True
        for key in ("tcp_ms", "tls_ms"):
            values = sorted(int(s[key]) for s in reachable_samples if s.get(key) is not None)
            if values:
                aggregate[f"{key}_min"] = values[0]
                aggregate[f"{key}_max"] = values[-1]
                aggregate[f"{key}_med"] = values[len(values) // 2]
                aggregate[key] = aggregate[f"{key}_med"]
    else:
        aggregate["reachable"] = False
        errors = [s.get("error") for s in samples if s.get("error")]
        if errors:
            aggregate["error"] = errors[-1]
    return aggregate


def collect_anthropic_endpoints(
    hosts: tuple[str, ...] = (
        "api.anthropic.com",
        "claude.ai",
        "console.anthropic.com",
    ),
    timeout: int = 6,
    samples: int = 1,
    probe: Callable[[str, int, int], dict] | None = None,
) -> CheckResult:
    probe = probe or _probe_endpoint
    samples = max(1, int(samples))
    endpoints: list[dict] = []
    reachable_count = 0
    for host in hosts:
        if samples == 1:
            data = probe(host, 443, timeout)
        else:
            raw = [probe(host, 443, timeout) for _ in range(samples)]
            data = _aggregate_samples(raw)
        endpoints.append(data)
        if data.get("reachable"):
            reachable_count += 1

    total = len(hosts)
    value = {"endpoints": endpoints, "reachable": reachable_count, "total": total}
    if reachable_count == total:
        return CheckResult(status="ok", source="tcp-tls", value=value)
    if reachable_count == 0:
        return CheckResult(
            status="error",
            source="tcp-tls",
            value=value,
            error=f"0/{total} Anthropic endpoints reachable",
        )
    return CheckResult(
        status="warning",
        source="tcp-tls",
        value=value,
        error=f"{reachable_count}/{total} Anthropic endpoints reachable",
    )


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
