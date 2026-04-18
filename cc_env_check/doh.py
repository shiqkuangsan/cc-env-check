from __future__ import annotations

import json
import urllib.parse
import urllib.request

DOH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "https://1.1.1.1/dns-query"),
    ("google", "https://8.8.8.8/resolve"),
)

RECORD_TYPES = {"A": 1, "AAAA": 28}


def resolve(name: str, record_type: str = "A", timeout: int = 5) -> list[str]:
    qtype = RECORD_TYPES.get(record_type.upper())
    if qtype is None:
        raise ValueError(f"unsupported record type: {record_type}")

    last_error: Exception | None = None
    for provider, endpoint in DOH_ENDPOINTS:
        params = urllib.parse.urlencode({"name": name, "type": qtype})
        url = f"{endpoint}?{params}"
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "cc-env-check/doh",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                charset = response.headers.get_content_charset() or "utf-8"
                payload = json.loads(response.read().decode(charset))
        except Exception as exc:
            last_error = exc
            continue

        answers = payload.get("Answer") or []
        records: list[str] = []
        for item in answers:
            if item.get("type") == qtype and item.get("data"):
                records.append(item["data"].strip())
        if records:
            return records
        last_error = ValueError(f"{provider} returned no {record_type} records")

    raise last_error or RuntimeError("all DoH providers failed")
