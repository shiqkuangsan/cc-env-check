from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .models import CheckResult


class URLJSONClient:
    def __init__(self, force_family: int | None = None, no_proxy: bool = False):
        self._force_family = force_family
        self._no_proxy = no_proxy

    def get_json(self, url: str, timeout: int = 6):
        if not url.startswith("https://"):
            raise ValueError(f"Insecure URL blocked: {url}")

        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "claude-check/2",
                "Accept": "application/json",
            },
        )

        if self._no_proxy:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            open_call = opener.open
        else:
            open_call = urllib.request.urlopen

        if self._force_family is not None:
            original = socket.getaddrinfo
            forced = self._force_family

            def _filtered(host, port, *args, **kwargs):
                infos = original(host, port, *args, **kwargs)
                filtered_infos = [info for info in infos if info[0] == forced]
                if not filtered_infos:
                    raise OSError(f"no address of family {forced} for {host}")
                return filtered_infos

            socket.getaddrinfo = _filtered
            try:
                with open_call(request, timeout=timeout) as response:
                    charset = response.headers.get_content_charset() or "utf-8"
                    return json.loads(response.read().decode(charset))
            finally:
                socket.getaddrinfo = original
        else:
            with open_call(request, timeout=timeout) as response:
                charset = response.headers.get_content_charset() or "utf-8"
                return json.loads(response.read().decode(charset))


def _parse_ipapi(payload: dict) -> dict[str, str]:
    if payload.get("error"):
        raise ValueError(payload.get("reason") or "ipapi.co returned an error")
    return {
        "ip": payload.get("ip", ""),
        "country": payload.get("country_name", ""),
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


def fetch_public_network_info(session=None) -> CheckResult:
    client = session or URLJSONClient()
    attempts: dict[str, str] = {}

    for name, url, parser in PUBLIC_NETWORK_PROVIDERS:
        try:
            payload = client.get_json(url, timeout=6)
            value = parser(payload)
            if not value.get("ip"):
                raise ValueError("provider returned no public IP")
            return CheckResult(status="ok", value=value, source=name)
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
    try:
        payload = client.get_json("https://ipapi.co/json/", timeout=6)
        value = _parse_ipapi(payload)
        if not value.get("ip"):
            raise ValueError("no IP in payload")
        return CheckResult(status="ok", source="ipapi.co", value=value)
    except Exception as exc:
        return CheckResult(
            status="warning",
            source="ipapi.co",
            error=str(exc),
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
    try:
        payload = client.get_json("https://ipapi.co/json/", timeout=6)
        direct = _parse_ipapi(payload)
    except Exception as exc:
        return CheckResult(
            status="warning",
            source="direct",
            error=str(exc),
        )

    direct_ip = direct.get("ip", "")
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
