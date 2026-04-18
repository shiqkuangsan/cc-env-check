from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CheckResult:
    status: str
    value: Any = None
    source: str = ""
    error: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "status": self.status,
            "value": self.value,
            "source": self.source,
            "error": self.error,
            "details": self.details,
        }
        return {key: value for key, value in payload.items() if value not in ({}, None)}


@dataclass
class DiagnosticReport:
    local: dict[str, CheckResult]
    public_network: CheckResult
    reputation: dict[str, CheckResult]
    timezone: CheckResult
    warnings: list[str] = field(default_factory=list)
    cli_timezone: CheckResult | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
