# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`cc-env-check` is a zero-dependency Python CLI tool that diagnoses network environment issues (LAN IP, IPv6, DNS, public IP geolocation, proxy vars, IP reputation, timezone) for Claude CLI users.

## Running

```bash
python3 ip_check.py              # table output (default)
python3 ip_check.py --json       # JSON output
python3 ip_check.py --verbose    # show provider/collector failures
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

No third-party test framework — standard `unittest` only. Tests live in `tests/` (not `cc_env_check/`).

## Requirements

- Python 3.9+ (uses `zoneinfo`, stdlib only — no pip dependencies)

## Non-obvious behaviors

- **Exit codes**: 0 = public network check succeeded; 1 = both providers failed
- **NO_COLOR**: renderer respects `NO_COLOR` env var and auto-disables color in non-TTY
- **TZ**: if `TZ` env var is set, timezone detection uses it directly
- **DNS detection**: platform-specific — `scutil --dns` on macOS, `resolvectl` on Linux, PowerShell on Windows
- **HTTPS-only**: `URLJSONClient` rejects non-HTTPS URLs at the client level
- **UI language**: table labels and error messages are in Chinese (intentional, China-focused tool)
