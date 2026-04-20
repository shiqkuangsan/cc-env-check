from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .i18n import labels as _labels_for


def _load(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    flat: dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            sub_prefix = f"{prefix}.{key}" if prefix else key
            flat.update(_flatten(value, sub_prefix))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            flat.update(_flatten(value, f"{prefix}[{idx}]"))
    else:
        flat[prefix] = obj
    return flat


def diff_payloads(left: dict[str, Any], right: dict[str, Any]) -> list[tuple[str, Any, Any]]:
    flat_left = _flatten(left)
    flat_right = _flatten(right)
    keys = sorted(set(flat_left) | set(flat_right))
    changes: list[tuple[str, Any, Any]] = []
    for key in keys:
        lv = flat_left.get(key, "<missing>")
        rv = flat_right.get(key, "<missing>")
        if lv != rv:
            changes.append((key, lv, rv))
    return changes


def render_diff(changes: list[tuple[str, Any, Any]], lang: str = "zh") -> str:
    L = _labels_for(lang)
    if not changes:
        return L["diff_identical"] + "\n"
    header = f"{len(changes)} differences:" if lang == "en" else f"共 {len(changes)} 项差异:"
    lines = [header]
    for key, lv, rv in changes:
        lines.append(f"- {key}")
        lines.append(f"    A: {lv!r}")
        lines.append(f"    B: {rv!r}")
    return "\n".join(lines) + "\n"


def compare_files(path_a: str, path_b: str, lang: str = "zh") -> str:
    left = _load(path_a)
    right = _load(path_b)
    return render_diff(diff_payloads(left, right), lang)
