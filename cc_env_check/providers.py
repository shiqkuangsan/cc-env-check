from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .models import CheckResult


class URLJSONClient:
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
        with urllib.request.urlopen(request, timeout=timeout) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            body = response.read().decode(charset)
            return json.loads(body)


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
