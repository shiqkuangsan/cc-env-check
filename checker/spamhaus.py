from __future__ import annotations

import ipaddress
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

DROP_URLS: tuple[str, ...] = (
    "https://www.spamhaus.org/drop/drop.txt",
    "https://www.spamhaus.org/drop/edrop.txt",
)

CACHE_TTL = 86400


def _default_cache_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "cc-env-check" / "spamhaus-drop.txt"


def _fetch(url: str, timeout: int) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "cc-env-check/2"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def download_drop_lists(timeout: int = 10, urls: tuple[str, ...] | None = None) -> str:
    chunks: list[str] = []
    errors: list[str] = []
    for url in urls or DROP_URLS:
        try:
            chunks.append(_fetch(url, timeout))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")
    if not chunks:
        raise RuntimeError("; ".join(errors) or "no DROP list fetched")
    return "\n".join(chunks)


def _parse_lines(text: str) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        head = line.split(";", 1)[0].strip()
        if not head:
            continue
        try:
            net = ipaddress.ip_network(head, strict=False)
        except ValueError:
            continue
        networks.append((net, line))
    return networks


def load_cached_cidrs(
    cache_path: Path | None = None,
    ttl: int = CACHE_TTL,
    downloader=download_drop_lists,
    now: float | None = None,
) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    path = cache_path or _default_cache_path()
    current = now if now is not None else time.time()

    fresh_text: str | None = None
    stale_text: str | None = None
    if path.exists():
        try:
            cached = path.read_text(encoding="utf-8")
        except OSError:
            cached = None
        if cached is not None:
            try:
                mtime = path.stat().st_mtime
            except OSError:
                mtime = 0.0
            if current - mtime <= ttl:
                fresh_text = cached
            else:
                stale_text = cached

    if fresh_text is not None:
        return _parse_lines(fresh_text)

    try:
        text = downloader()
    except Exception:
        if stale_text is not None:
            return _parse_lines(stale_text)
        raise

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass
    return _parse_lines(text)


def match_ip(ip: str, entries) -> list[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return []
    hits: list[str] = []
    for network, line in entries:
        if addr.version != network.version:
            continue
        if addr in network:
            hits.append(line)
    return hits
