from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from .models import CheckResult
from . import spamhaus

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
SPECIAL_NETWORKS: tuple[tuple[ipaddress._BaseNetwork, str, str], ...] = (
    (ipaddress.ip_network("100.64.0.0/10"), "cgnat", "Carrier-Grade NAT"),
    (ipaddress.ip_network("198.18.0.0/15"), "benchmarking", "Benchmarking"),
    (ipaddress.ip_network("fc00::/7"), "ula", "Unique Local Address"),
)
RIPESTAT_CACHE_TTL = 6 * 3600
RIPESTAT_CACHE_MAX_STALE = 7 * 86400


class URLJSONClient:
    def __init__(self, force_family: int | None = None, no_proxy: bool = False):
        self._force_family = force_family
        self._no_proxy = no_proxy

    def get_json(self, url: str, timeout: int = 6):
        return json.loads(self.get_text(url, timeout, accept="application/json"))

    def get_text(self, url: str, timeout: int = 6, accept: str = "*/*") -> str:
        if not url.startswith("https://"):
            raise ValueError(f"Insecure URL blocked: {url}")

        if self._force_family is not None:
            return self._get_text_forced_family(url, timeout, accept)

        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "claude-check/2",
                "Accept": accept,
            },
        )
        if self._no_proxy:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            open_call = opener.open
        else:
            open_call = urllib.request.urlopen
        with open_call(request, timeout=timeout) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            return response.read().decode(charset, errors="replace")

    def _get_text_forced_family(self, url: str, timeout: int, accept: str) -> str:
        import http.client
        import ssl as _ssl

        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        infos = socket.getaddrinfo(host, port, self._force_family, socket.SOCK_STREAM)
        if not infos:
            raise OSError(f"no address of family {self._force_family} for {host}")

        last_exc: Exception | None = None
        context = _ssl.create_default_context()
        for info in infos:
            family, socktype, proto, _canon, sockaddr = info
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            try:
                sock.connect(sockaddr)
            except OSError as exc:
                last_exc = exc
                sock.close()
                continue
            try:
                conn = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=context
                )
                conn.sock = context.wrap_socket(sock, server_hostname=host)
                conn.request(
                    "GET",
                    path,
                    headers={
                        "Host": host,
                        "User-Agent": "claude-check/2",
                        "Accept": accept,
                        "Connection": "close",
                    },
                )
                response = conn.getresponse()
                charset = response.headers.get_content_charset() or "utf-8"
                body = response.read().decode(charset, errors="replace")
                conn.close()
                return body
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                try:
                    sock.close()
                except OSError:
                    pass
                continue
        raise last_exc or OSError("forced-family request failed")


def classify_special_range(ip: str) -> CheckResult:
    if not ip:
        return CheckResult(
            status="warning",
            source="special-range",
            error="missing public IP",
        )
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        return CheckResult(status="warning", source="special-range", error=str(exc))

    kind = "public"
    label = "Public"
    is_special = False

    if ip == "255.255.255.255":
        kind = "limited-broadcast"
        label = "Limited Broadcast"
        is_special = True
    else:
        for network, candidate_kind, candidate_label in SPECIAL_NETWORKS:
            if addr in network:
                kind = candidate_kind
                label = candidate_label
                is_special = True
                break
        if not is_special:
            if any(addr in network for network in DOCUMENTATION_NETWORKS):
                kind = "documentation"
                label = "Documentation"
                is_special = True
            elif addr.is_loopback:
                kind = "loopback"
                label = "Loopback"
                is_special = True
            elif addr.is_link_local:
                kind = "link-local"
                label = "Link Local"
                is_special = True
            elif addr.is_multicast:
                kind = "multicast"
                label = "Multicast"
                is_special = True
            elif addr.is_private:
                kind = "private"
                label = "Private"
                is_special = True

    return CheckResult(
        status="error" if is_special else "ok",
        source="special-range",
        value={"ip": ip, "kind": kind, "label": label, "is_special": is_special},
    )


def _unwrap_data(payload: dict) -> dict:
    data = payload.get("data") if isinstance(payload, dict) else None
    return data if isinstance(data, dict) else payload


def _default_ripestat_cache_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "cc-env-check" / "ripestat"


def _ripestat_cache_path(kind: str, resource: str) -> Path:
    safe_resource = "".join(
        ch if ch.isalnum() or ch in {"-", "_", "."} else "_"
        for ch in resource.strip()
    )[:80] or "unknown"
    return _default_ripestat_cache_dir() / f"{kind}-{safe_resource}.json"


def _read_json_cache(path: Path, max_age: int) -> dict | None:
    try:
        if not path.exists():
            return None
        age = time.time() - path.stat().st_mtime
        if age > max_age:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _write_json_cache(path: Path, payload: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
    except Exception:  # noqa: BLE001
        return


def _get_json_with_cache(
    *,
    client,
    url: str,
    cache_kind: str,
    cache_resource: str,
    cache_path: Path | None = None,
    ttl: int = RIPESTAT_CACHE_TTL,
    max_stale: int = RIPESTAT_CACHE_MAX_STALE,
    timeout: int = 6,
) -> tuple[dict, dict[str, bool], Path]:
    path = cache_path or _ripestat_cache_path(cache_kind, cache_resource)
    fresh = _read_json_cache(path, ttl)
    if isinstance(fresh, dict):
        return fresh, {"cache_hit": True}, path

    try:
        payload = client.get_json(url, timeout=timeout)
        return payload, {}, path
    except Exception:
        stale = _read_json_cache(path, max_stale)
        if isinstance(stale, dict):
            return stale, {"cache_fallback": True}, path
        raise


def _parse_ipapi(payload: dict) -> dict[str, str]:
    if payload.get("error"):
        raise ValueError(payload.get("reason") or "ipapi.co returned an error")
    return {
        "ip": payload.get("ip", ""),
        "country": payload.get("country_name", ""),
        "country_code": (payload.get("country") or "").upper(),
        "region": payload.get("region", ""),
        "city": payload.get("city", ""),
        "isp": payload.get("org", ""),
        "org": payload.get("org", ""),
        "timezone": payload.get("timezone", ""),
    }


def _parse_ipwhois(payload: dict) -> dict[str, str]:
    if not payload.get("success", True):
        raise ValueError(payload.get("message") or "ipwho.is returned an error")
    connection = payload.get("connection") or {}
    timezone = payload.get("timezone") or {}
    return {
        "ip": payload.get("ip", ""),
        "country": payload.get("country", ""),
        "country_code": (payload.get("country_code") or "").upper(),
        "region": payload.get("region", ""),
        "city": payload.get("city", ""),
        "isp": connection.get("isp", ""),
        "org": connection.get("org", ""),
        "timezone": timezone.get("id", ""),
    }


PUBLIC_NETWORK_PROVIDERS: tuple[tuple[str, str, Callable[[dict], dict[str, str]]], ...] = (
    ("ipapi.co", "https://ipapi.co/json/", _parse_ipapi),
    ("ipwho.is", "https://ipwho.is/", _parse_ipwhois),
)

_MAX_PUBLIC_FIELD_LEN = 200


def _sanitize_text_field(value: object) -> str:
    if value is None:
        return ""
    text = str(value)
    cleaned = "".join(ch for ch in text if ch == " " or (ch.isprintable() and ord(ch) >= 0x20))
    cleaned = cleaned.strip()
    if len(cleaned) > _MAX_PUBLIC_FIELD_LEN:
        cleaned = cleaned[:_MAX_PUBLIC_FIELD_LEN]
    return cleaned


def _sanitize_public_info(value: dict) -> dict:
    ip_raw = (value.get("ip") or "").strip()
    try:
        ip_canonical = str(ipaddress.ip_address(ip_raw))
    except ValueError as exc:
        raise ValueError(f"provider returned invalid public IP: {ip_raw!r}") from exc
    return {
        "ip": ip_canonical,
        "country": _sanitize_text_field(value.get("country")),
        "country_code": _sanitize_text_field(value.get("country_code")).upper(),
        "region": _sanitize_text_field(value.get("region")),
        "city": _sanitize_text_field(value.get("city")),
        "isp": _sanitize_text_field(value.get("isp")),
        "org": _sanitize_text_field(value.get("org")),
        "timezone": _sanitize_text_field(value.get("timezone")),
    }


def fetch_public_network_info(session=None) -> CheckResult:
    client = session or URLJSONClient()
    attempts: dict[str, str] = {}

    for name, url, parser in PUBLIC_NETWORK_PROVIDERS:
        try:
            payload = client.get_json(url, timeout=6)
            value = parser(payload)
            if not value.get("ip"):
                raise ValueError("provider returned no public IP")
            sanitized = _sanitize_public_info(value)
            return CheckResult(status="ok", value=sanitized, source=name)
        except Exception as exc:  # noqa: BLE001
            attempts[name] = str(exc)

    first_source = PUBLIC_NETWORK_PROVIDERS[0][0]
    joined = "; ".join(f"{name}: {message}" for name, message in attempts.items())
    return CheckResult(
        status="error",
        source=first_source,
        error=joined or "all providers failed",
        details={"attempts": attempts},
    )


def fetch_public_ip_family(family: int, session=None) -> CheckResult:
    client = session or URLJSONClient(force_family=family)
    attempts: dict[str, str] = {}
    for name, url, parser in PUBLIC_NETWORK_PROVIDERS:
        try:
            payload = client.get_json(url, timeout=6)
            value = parser(payload)
            if not value.get("ip"):
                raise ValueError("no IP in payload")
            sanitized = _sanitize_public_info(value)
            return CheckResult(status="ok", source=name, value=sanitized)
        except Exception as exc:  # noqa: BLE001
            attempts[name] = str(exc)

    first_source = PUBLIC_NETWORK_PROVIDERS[0][0]
    joined = "; ".join(f"{n}: {m}" for n, m in attempts.items())
    return CheckResult(
        status="warning",
        source=first_source,
        error=joined or "all providers failed",
        details={"attempts": attempts},
    )


def fetch_dual_stack(session_v4=None, session_v6=None) -> CheckResult:
    v4 = fetch_public_ip_family(socket.AF_INET, session=session_v4)
    v6 = fetch_public_ip_family(socket.AF_INET6, session=session_v6)

    value = {
        "v4": v4.value if v4.status == "ok" else None,
        "v6": v6.value if v6.status == "ok" else None,
        "v4_error": v4.error,
        "v6_error": v6.error,
    }

    if v4.status != "ok" or v6.status != "ok":
        return CheckResult(
            status="warning",
            source="dual-stack",
            value=value,
            error="; ".join(
                [msg for msg in (v4.error, v6.error) if msg]
            ) or "incomplete dual-stack data",
        )

    v4_country = (v4.value or {}).get("country", "").strip()
    v6_country = (v6.value or {}).get("country", "").strip()
    if v4_country and v6_country and v4_country != v6_country:
        return CheckResult(
            status="error",
            source="dual-stack",
            value=value,
            error=f"v4 country={v4_country}, v6 country={v6_country}",
        )
    return CheckResult(status="ok", source="dual-stack", value=value)


def fetch_proxy_effective(proxied_ip: str | None, session_direct=None) -> CheckResult:
    client = session_direct or URLJSONClient(no_proxy=True)
    attempts: dict[str, str] = {}
    direct: dict[str, str] = {}
    for name, url, parser in PUBLIC_NETWORK_PROVIDERS:
        try:
            payload = client.get_json(url, timeout=6)
            direct = parser(payload)
            if direct.get("ip"):
                break
        except Exception as exc:  # noqa: BLE001
            attempts[name] = str(exc)
    if not direct.get("ip"):
        joined = "; ".join(f"{n}: {m}" for n, m in attempts.items())
        return CheckResult(
            status="warning",
            source="direct",
            error=joined or "all direct providers failed",
            details={"attempts": attempts},
        )

    direct_ip_raw = direct.get("ip", "")
    try:
        direct_ip = str(ipaddress.ip_address(direct_ip_raw.strip()))
    except (ValueError, AttributeError):
        direct_ip = ""
    value = {"direct_ip": direct_ip, "proxied_ip": proxied_ip or ""}

    if not proxied_ip or not direct_ip:
        return CheckResult(status="warning", source="direct", value=value, error="missing IP for comparison")

    if proxied_ip == direct_ip:
        return CheckResult(
            status="error",
            source="direct",
            value=value,
            error=f"proxy env set but effective IP equals direct IP ({direct_ip})",
        )
    return CheckResult(status="ok", source="direct", value=value)


def fetch_proxycheck_risk(ip: str, session=None) -> CheckResult:
    client = session or URLJSONClient()
    url = f"https://proxycheck.io/v2/{urllib.parse.quote(ip)}?risk=1&vpn=1&asn=1"
    try:
        payload = client.get_json(url, timeout=6)
        data = payload.get(ip, {})
        risk_value = data.get("risk")
        risk_score = int(risk_value) if risk_value is not None else None
        if risk_score is None:
            raise ValueError("proxycheck.io returned no risk score")
        if risk_score < 30:
            level = "low"
            status = "ok"
        elif risk_score < 70:
            level = "warning"
            status = "warning"
        else:
            level = "high"
            status = "error"
        return CheckResult(
            status=status,
            source="proxycheck.io",
            value={
                "risk_score": risk_score,
                "risk_level": level,
                "type": data.get("type", ""),
                "proxy": data.get("proxy") == "yes",
            },
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            status="warning",
            source="proxycheck.io",
            error=str(exc),
        )


def fetch_cloudflare_trace(timeout: int = 6, session=None) -> CheckResult:
    url = "https://www.cloudflare.com/cdn-cgi/trace"
    client = session or URLJSONClient()
    try:
        text = client.get_text(url, timeout, accept="text/plain")
        data: dict[str, str] = {}
        for line in text.splitlines():
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            data[key.strip()] = value.strip()
        if not data:
            raise ValueError("empty trace payload")
        value = {
            "ip": data.get("ip", ""),
            "loc": data.get("loc", ""),
            "colo": data.get("colo", ""),
            "warp": data.get("warp", ""),
            "gateway": data.get("gateway", ""),
        }
        if not value["ip"]:
            raise ValueError("no ip in trace payload")
        return CheckResult(status="ok", source="cdn-cgi/trace", value=value)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            status="warning",
            source="cdn-cgi/trace",
            error=str(exc),
        )


def fetch_asn_type(ip: str, session=None) -> CheckResult:
    if not ip:
        return CheckResult(
            status="warning",
            source="ipwho.is",
            error="missing public IP",
        )
    client = session or URLJSONClient()
    url = f"https://ipwho.is/{urllib.parse.quote(ip)}?fields=connection,country_code"
    try:
        payload = client.get_json(url, timeout=6)
        if payload.get("success") is False:
            raise ValueError(payload.get("message") or "ipwho.is returned failure")
        connection = payload.get("connection") or {}
        conn_type = (connection.get("type") or "").strip().lower()
        value = {
            "type": conn_type,
            "isp": connection.get("isp", ""),
            "org": connection.get("org", ""),
            "domain": connection.get("domain", ""),
            "country_code": payload.get("country_code", ""),
        }
        if conn_type in {"hosting", "datacenter"}:
            status = "warning"
        else:
            status = "ok"
        return CheckResult(status=status, source="ipwho.is", value=value)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            status="warning",
            source="ipwho.is",
            error=str(exc),
        )


def fetch_spamhaus_drop(ip: str, loader=None) -> CheckResult:
    if not ip:
        return CheckResult(
            status="warning",
            source="spamhaus",
            error="missing public IP",
        )
    loader_fn = loader or spamhaus.load_cached_cidrs
    try:
        entries = loader_fn()
        hits = spamhaus.match_ip(ip, entries)
        if hits:
            return CheckResult(
                status="error",
                source="spamhaus",
                value={"hits": hits, "ip": ip},
            )
        return CheckResult(
            status="ok",
            source="spamhaus",
            value={"hits": [], "ip": ip},
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            status="warning",
            source="spamhaus",
            error=str(exc),
        )


def fetch_network_info(
    ip: str,
    session=None,
    cache_path: Path | None = None,
    ttl: int = RIPESTAT_CACHE_TTL,
    max_stale: int = RIPESTAT_CACHE_MAX_STALE,
) -> CheckResult:
    if not ip:
        return CheckResult(status="warning", source="RIPEstat", error="missing public IP")
    client = session or URLJSONClient()
    url = f"https://stat.ripe.net/data/network-info/data.json?resource={urllib.parse.quote(ip)}"
    try:
        payload, details, cache_file = _get_json_with_cache(
            client=client,
            url=url,
            cache_kind="network-info",
            cache_resource=ip,
            cache_path=cache_path,
            ttl=ttl,
            max_stale=max_stale,
        )
        data = _unwrap_data(payload)
        prefix = (data.get("prefix") or "").strip()
        asns = [str(item) for item in (data.get("asns") or []) if str(item).strip()]
        if not prefix:
            raise ValueError("missing prefix")
        if not details.get("cache_hit") and not details.get("cache_fallback"):
            _write_json_cache(cache_file, payload)
        return CheckResult(
            status="ok",
            source="RIPEstat",
            value={"prefix": prefix, "asns": asns},
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="warning", source="RIPEstat", error=str(exc))


def fetch_rir(
    resource: str,
    session=None,
    cache_path: Path | None = None,
    ttl: int = RIPESTAT_CACHE_TTL,
    max_stale: int = RIPESTAT_CACHE_MAX_STALE,
) -> CheckResult:
    if not resource:
        return CheckResult(status="warning", source="RIPEstat", error="missing resource")
    client = session or URLJSONClient()
    url = f"https://stat.ripe.net/data/rir/data.json?resource={urllib.parse.quote(resource)}"
    try:
        payload, details, cache_file = _get_json_with_cache(
            client=client,
            url=url,
            cache_kind="rir",
            cache_resource=resource,
            cache_path=cache_path,
            ttl=ttl,
            max_stale=max_stale,
        )
        data = _unwrap_data(payload)
        rirs = [str(item.get("rir")) for item in (data.get("rirs") or []) if item.get("rir")]
        if not rirs:
            raise ValueError("missing RIR")
        if not details.get("cache_hit") and not details.get("cache_fallback"):
            _write_json_cache(cache_file, payload)
        return CheckResult(
            status="ok",
            source="RIPEstat",
            value={"resource": data.get("resource") or resource, "rirs": rirs},
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="warning", source="RIPEstat", error=str(exc))


def fetch_routing_status(
    resource: str,
    session=None,
    cache_path: Path | None = None,
    ttl: int = RIPESTAT_CACHE_TTL,
    max_stale: int = RIPESTAT_CACHE_MAX_STALE,
) -> CheckResult:
    if not resource:
        return CheckResult(status="warning", source="RIPEstat", error="missing resource")
    client = session or URLJSONClient()
    url = f"https://stat.ripe.net/data/routing-status/data.json?resource={urllib.parse.quote(resource)}"
    try:
        payload, details, cache_file = _get_json_with_cache(
            client=client,
            url=url,
            cache_kind="routing-status",
            cache_resource=resource,
            cache_path=cache_path,
            ttl=ttl,
            max_stale=max_stale,
        )
        data = _unwrap_data(payload)
        origins = [str(item.get("origin")) for item in (data.get("origins") or []) if item.get("origin") is not None]
        v4 = (data.get("visibility") or {}).get("v4") or {}
        value = {
            "resource": data.get("resource") or resource,
            "announced": bool(origins),
            "origins": origins,
            "first_seen": ((data.get("first_seen") or {}).get("time") or ""),
            "last_seen": ((data.get("last_seen") or {}).get("time") or ""),
            "visibility": {
                "v4_seen": int(v4.get("ris_peers_seeing") or 0),
                "v4_total": int(v4.get("total_ris_peers") or 0),
            },
        }
        if not value["resource"]:
            raise ValueError("missing routing resource")
        if not details.get("cache_hit") and not details.get("cache_fallback"):
            _write_json_cache(cache_file, payload)
        status = "ok" if value["announced"] else "warning"
        error = None if value["announced"] else "prefix not announced"
        return CheckResult(
            status=status,
            source="RIPEstat",
            value=value,
            error=error,
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="warning", source="RIPEstat", error=str(exc))


def fetch_rpki_status(
    asn: str,
    prefix: str,
    session=None,
    cache_path: Path | None = None,
    ttl: int = RIPESTAT_CACHE_TTL,
    max_stale: int = RIPESTAT_CACHE_MAX_STALE,
) -> CheckResult:
    if not asn or not prefix:
        return CheckResult(status="warning", source="RIPEstat", error="missing ASN or prefix")
    client = session or URLJSONClient()
    url = (
        "https://stat.ripe.net/data/rpki-validation/data.json"
        f"?resource={urllib.parse.quote(str(asn))}&prefix={urllib.parse.quote(prefix)}"
    )
    try:
        payload, details, cache_file = _get_json_with_cache(
            client=client,
            url=url,
            cache_kind="rpki",
            cache_resource=f"{asn}-{prefix}",
            cache_path=cache_path,
            ttl=ttl,
            max_stale=max_stale,
        )
        data = _unwrap_data(payload)
        status_value = (data.get("status") or "").strip().lower()
        if not status_value:
            raise ValueError("missing RPKI status")
        if not details.get("cache_hit") and not details.get("cache_fallback"):
            _write_json_cache(cache_file, payload)
        value = {
            "status": status_value,
            "validator": data.get("validator") or "",
            "validating_roas": data.get("validating_roas") or [],
        }
        if status_value == "valid":
            status = "ok"
            error = None
        elif status_value.startswith("invalid"):
            status = "error"
            error = f"RPKI {status_value}"
        else:
            status = "warning"
            error = f"RPKI {status_value}"
        return CheckResult(
            status=status,
            source="RIPEstat",
            value=value,
            error=error,
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(status="warning", source="RIPEstat", error=str(exc))


def fetch_stopforumspam(ip: str, session=None) -> CheckResult:
    client = session or URLJSONClient()
    url = f"https://api.stopforumspam.org/api?json=1&ip={urllib.parse.quote(ip)}"
    try:
        payload = client.get_json(url, timeout=6)
        data = payload.get("ip", {})
        appears = bool(data.get("appears"))
        confidence = float(data.get("confidence", 0))
        frequency = int(data.get("frequency", 0))
        value = {
            "appears": appears,
            "confidence": confidence,
            "frequency": frequency,
            "last_seen": (data.get("lastseen") or "")[:10],
        }
        if not appears:
            return CheckResult(status="ok", source="stopforumspam", value=value)
        if confidence < 30:
            status = "warning"
        else:
            status = "error"
        return CheckResult(status=status, source="stopforumspam", value=value)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            status="warning",
            source="stopforumspam",
            error=str(exc),
        )
