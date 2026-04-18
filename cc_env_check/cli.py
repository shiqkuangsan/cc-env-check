from __future__ import annotations

import argparse
import datetime as dt
import os
import platform
import subprocess
import sys

from .collectors import (
    collect_cli_timezone,
    collect_dns_servers,
    collect_ipv6,
    collect_lan_ip,
    collect_proxy_envs,
    compare_timezones,
    timezone_offset_from_name,
)
from .models import CheckResult, DiagnosticReport
from .providers import URLJSONClient, fetch_proxycheck_risk, fetch_public_network_info, fetch_stopforumspam
from .renderers import render_json, render_table


def build_report(http_client=None, env=None, runner=None, platform_name=None) -> DiagnosticReport:
    env = dict(os.environ if env is None else env)
    runner = runner or subprocess.run
    platform_name = platform_name or platform.system()
    http_client = http_client or URLJSONClient()

    local = {
        "lan_ip": collect_lan_ip(),
        "ipv6": collect_ipv6(),
        "dns_servers": collect_dns_servers(platform_name=platform_name, runner=runner),
        "proxy_envs": collect_proxy_envs(env),
    }

    cli_timezone = collect_cli_timezone(env=env, platform_name=platform_name, runner=runner)
    public_network = fetch_public_network_info(session=http_client)
    reputation: dict[str, CheckResult] = {}
    warnings: list[str] = []

    if public_network.status == "ok":
        public_ip = public_network.value.get("ip", "")
        public_network.value["source"] = public_network.source
        if public_ip:
            reputation["risk"] = fetch_proxycheck_risk(public_ip, session=http_client)
            reputation["abuse"] = fetch_stopforumspam(public_ip, session=http_client)
        else:
            reputation["risk"] = CheckResult(
                status="warning",
                source="internal",
                error="public IP missing from provider payload",
            )
            reputation["abuse"] = CheckResult(
                status="warning",
                source="internal",
                error="public IP missing from provider payload",
            )
            warnings.append("public network payload did not include an IP address")

        cli_value = cli_timezone.value or {}
        cli_offset = dt.timedelta(seconds=int(cli_value.get("offset_seconds", 0)))
        timezone = compare_timezones(
            cli_tz_name=cli_value.get("name", "Unknown"),
            cli_offset=cli_offset,
            cli_is_iana=bool(cli_value.get("is_iana")),
            public_tz_name=public_network.value.get("timezone"),
            public_offset=timezone_offset_from_name(public_network.value.get("timezone")),
        )
    else:
        reputation["risk"] = CheckResult(
            status="warning",
            source="internal",
            error="skipped because public network lookup failed",
        )
        reputation["abuse"] = CheckResult(
            status="warning",
            source="internal",
            error="skipped because public network lookup failed",
        )
        timezone = CheckResult(
            status="warning",
            source="comparison",
            value="public_timezone_unavailable",
            error="public network lookup failed",
        )
        warnings.append("public network lookup failed")

    for section, result in {**local, **reputation, "timezone": timezone}.items():
        if result.status == "error":
            warnings.append(f"{section} check failed")

    return DiagnosticReport(
        local=local,
        public_network=public_network,
        reputation=reputation,
        timezone=timezone,
        warnings=warnings,
        cli_timezone=cli_timezone,
        metadata={
            "platform": platform_name,
            "python": platform.python_version(),
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        },
    )


def calculate_exit_code(report: DiagnosticReport) -> int:
    if report.public_network.status == "error":
        return 1
    return 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Claude environment reliability checker")
    parser.add_argument("--json", action="store_true", dest="as_json", help="output JSON instead of table")
    parser.add_argument("--verbose", action="store_true", help="show provider and collector errors")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    report = build_report()
    if args.as_json:
        print(render_json(report))
    else:
        print(render_table(report, verbose=args.verbose))
    return calculate_exit_code(report)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
