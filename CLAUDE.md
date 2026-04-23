# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`cc-env-check` is a zero-dependency Python CLI tool that diagnoses network environment issues for Claude CLI users. Beyond basic signals (LAN IP, IPv6, DNS, public IP geolocation, proxy vars, IP reputation, timezone), it probes Anthropic endpoints directly, detects DNS pollution via DoH, checks system-level proxies, compares IPv4/IPv6 egress, verifies proxy effectiveness, and emits prioritized fix suggestions.

## Running

```bash
python3 -m checker                          # table output (default)
python3 -m checker --json                   # JSON output (hidden from --help; retained for scripted / pre-merge verification use)
python3 -m checker --verbose                # show provider/collector failures
python3 -m checker --check anthropic        # single check (see CHECK_ITEMS in cli.py)
python3 -m checker --target foo.com,bar.com # append hosts to Anthropic endpoint probe
python3 -m checker --timeout 10             # per-request HTTP timeout
python3 -m checker --yes                    # skip first-run consent prompt
python3 -m pip install -e . && cc-env-check # installed console script
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

No third-party test framework — standard `unittest` only. Tests live in `tests/` (not `checker/`).

## Pre-merge verification (purity / residential-detection changes)

When a change touches `checker/analyzer.py` (especially `compute_purity` or `analyze`), `CHECK_DEPENDENCIES["purity"]` in `cli.py`, any collector feeding purity (tun_mode / default_route / dns_pollution / cf_trace / network_info / ...), or any lookup table (`FAKE_IP_NETWORKS`, `WELL_KNOWN_PUBLIC_DNS`, `checker/oui.py`), you MUST run both before merging:

1. `python3 -m unittest discover -s tests` — full suite, must pass
2. `python3 -m checker --check purity --yes --json` — inspect live output end-to-end; confirm the `purity_verdict` / `findings` / `summary` match expectation for the current env (e.g. TUN intercepting → `likely-proxy`, clean ISP → `likely-isp-native`)

Mocked unit tests don't catch `CHECK_DEPENDENCIES` drift — if a required collector isn't scheduled under `--check purity`, the new signal becomes dead code in the real orchestration path even though tests pass. Past incident: FR-005 review (see `todos/lessons.md`) caught `tun-mode / dns-pollution / system-locale` missing from the purity closure, which silently neutered the `likely-proxy` verdict for `--check purity` users.

## Architecture

- `checker/cli.py` — entry, orchestrator; parallelizes collectors/providers via `concurrent.futures`
- `checker/collectors.py` — local signals (LAN, IPv6, DNS, proxy env, system proxy, DNS pollution, Anthropic endpoint probes, CLI timezone)
- `checker/providers.py` — HTTP JSON fetchers (`URLJSONClient` supports `force_family` / `no_proxy`); dual-stack + proxy-effective fetchers
- `checker/doh.py` — DoH client (Cloudflare 1.1.1.1 + Google 8.8.8.8 JSON API)
- `checker/analyzer.py` — cross-signal rule engine → `Finding` list + `summary` + `dimension_status`; key helpers: `_is_flow_proxied` (TUN / fake-ip / WARP any-of), `compute_purity`, `compute_dimension_status`
- `checker/renderers.py` — table + JSON output; decorates rows with interpretation tags
- `checker/models.py` — `CheckResult` / `Finding` / `DiagnosticReport` dataclasses

## Requirements

- Python 3.9+ (uses `zoneinfo`, stdlib only — no pip dependencies)

## Non-obvious behaviors

- **Exit codes**: 0 = ok; 1 = Anthropic endpoint check failed OR public network check failed
- **NO_COLOR**: renderer respects `NO_COLOR` env var and auto-disables color in non-TTY
- **TZ**: if `TZ` env var is set, timezone detection uses it directly
- **DNS detection**: platform-specific — `scutil --dns` on macOS, `resolvectl`/`/etc/resolv.conf` on Linux, PowerShell on Windows
- **System proxy detection**: `scutil --proxy` (macOS), PowerShell registry read (Windows), warning stub (Linux)
- **DNS pollution**: compares `socket.getaddrinfo("api.anthropic.com")` against DoH resolution; disjoint sets → pollution flagged
- **Anthropic endpoint probe**: raw socket + TLS handshake + HTTP HEAD; reports TCP/TLS/HTTP timings per host
- **Dual-stack comparison**: still forces `AF_INET` / `AF_INET6` inside `URLJSONClient`, but `build_report` runs it after the threaded collection phase to avoid contaminating other network checks
- **Proxy effectiveness**: compares `HTTPS_PROXY`-routed egress IP vs explicit no-proxy egress IP; same IP → warning (env proxy may be bypassed by system tun/fake-ip, which is often harmless)
- **HTTPS-only**: `URLJSONClient` rejects non-HTTPS URLs at the client level
- **Concurrency**: local/public/Anthropic/system checks run in the threaded phase; `dual-stack` is intentionally serialized afterward
- **Consent**: first-run notice is shown only when the selected check set actually hits third-party services; marker written to `~/.config/cc-env-check/consent` (respects `XDG_CONFIG_HOME`); bypass with `--yes`
- **Progress**: stderr-only (stdout stays pristine for JSON mode); single-line overwrite on TTY
- **UI language**: table labels, findings, and error messages are in Chinese (intentional, China-focused tool)
- **Finding classification**: findings carry `action_type` (`change-proxy` / `change-node` / `enable-ipv6-proxy` / `fix-dns` / `investigate` / `ignore` / ...) and `is_expected`; `proxy=direct`, DNS stub mismatch, and fake-ip range hits are auto-flagged `is_expected=True` when TUN is intercepting / fake-ip present / Cloudflare WARP|Gateway on, and rendered as `ℹ️ （预期副作用）` instead of counting as real warnings in `compute_summary`
- **Dimension status**: `build_report` computes a five-key dict (`ipv4` / `ipv6` / `dns` / `tun` / `anthropic` → `ok` / `warn` / `error` / `skip`) every run; rendered as a one-line 📊 banner at the top of the table and repeated in a 🤖 "AI 可读摘要" block near the bottom for LLM consumption
- **Per-endpoint Anthropic findings**: each unreachable endpoint becomes its own `error` finding and each `tls_ms > 3000` endpoint becomes its own `warning` finding, both with the hostname in the title, in addition to the aggregate summary finding
- **Backward-compatible JSON**: new fields (`anthropic` / `dns_pollution` / `system_proxy` / `dual_stack` / `proxy_effective` / `findings` / `summary` / `dimension_status`) are additive; `Finding.action_type` / `is_expected` / `expected_reason` are additive on each finding; existing key semantics unchanged
