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
class Finding:
    severity: str
    title: str
    advice: str
    related: list[str] = field(default_factory=list)
    is_expected: bool = False
    expected_reason: str = ""
    action_type: str = "investigate"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "severity": self.severity,
            "title": self.title,
            "advice": self.advice,
            "related": self.related,
            "action_type": self.action_type,
        }
        if self.is_expected:
            payload["is_expected"] = True
            if self.expected_reason:
                payload["expected_reason"] = self.expected_reason
        return payload


@dataclass
class DiagnosticReport:
    local: dict[str, CheckResult]
    public_network: CheckResult
    reputation: dict[str, CheckResult]
    timezone: CheckResult
    warnings: list[str] = field(default_factory=list)
    cli_timezone: CheckResult | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    system_proxy: CheckResult | None = None
    tun_mode: CheckResult | None = None
    dns_pollution: CheckResult | None = None
    anthropic: CheckResult | None = None
    dual_stack: CheckResult | None = None
    default_route: CheckResult | None = None
    gateway_mac: CheckResult | None = None
    system_locale: CheckResult | None = None
    proxy_effective: CheckResult | None = None
    cf_trace: CheckResult | None = None
    asn_type: CheckResult | None = None
    spamhaus_drop: CheckResult | None = None
    special_range: CheckResult | None = None
    network_info: CheckResult | None = None
    rir: CheckResult | None = None
    routing_status: CheckResult | None = None
    rpki: CheckResult | None = None
    purity_verdict: str = ""
    purity_confidence: str = ""
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    dimension_status: dict[str, str] = field(default_factory=dict)
