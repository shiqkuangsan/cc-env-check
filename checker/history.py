from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

MAX_ENTRIES = 1000


def _default_path() -> Path:
    base = os.environ.get("XDG_DATA_HOME")
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "cc-env-check" / "history.jsonl"


def _trim_to_max(path: Path, max_entries: int) -> None:
    try:
        with path.open("r", encoding="utf-8") as fp:
            lines = fp.readlines()
    except OSError:
        return
    if len(lines) <= max_entries:
        return
    kept = lines[-max_entries:]
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8") as fp:
            fp.writelines(kept)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def append_entry(
    payload: dict[str, Any],
    path: Path | None = None,
    max_entries: int = MAX_ENTRIES,
) -> Path:
    target = path or _default_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "generated_at": payload.get("metadata", {}).get("generated_at"),
        "summary": payload.get("summary"),
        "public_ip": payload.get("public_network", {}).get("value", {}).get("ip"),
        "country": payload.get("public_network", {}).get("value", {}).get("country"),
        "findings": [
            {"severity": f.get("severity"), "title": f.get("title")}
            for f in payload.get("findings", [])
        ],
    }
    with target.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(entry, ensure_ascii=False) + "\n")
    if max_entries > 0:
        _trim_to_max(target, max_entries)
    return target


def load_entries(limit: int | None = None, path: Path | None = None) -> list[dict[str, Any]]:
    target = path or _default_path()
    if not target.exists():
        return []
    entries: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if limit is not None and limit > 0:
        entries = entries[-limit:]
    return entries


def render_history(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return "暂无历史记录\n"
    lines = ["历史记录:"]
    for entry in entries:
        ts = entry.get("generated_at") or "-"
        ip = entry.get("public_ip") or "-"
        country = entry.get("country") or "-"
        summary = entry.get("summary") or "-"
        lines.append(f"- {ts}  IP={ip}  {country}  {summary}")
        for finding in (entry.get("findings") or [])[:3]:
            lines.append(
                f"    [{finding.get('severity')}] {finding.get('title')}"
            )
    return "\n".join(lines) + "\n"
