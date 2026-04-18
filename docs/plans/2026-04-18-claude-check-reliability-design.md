# Claude Check Reliability Design

## Goal

Refactor `claude_check` into a more reliable diagnostic tool without changing the basic user workflow of running `python ip_check.py`.

## Problems In The Current Script

- Core public-IP lookup depends on a single HTTP endpoint.
- Risk checks are conditionally skipped based on another provider's opinion.
- Errors are swallowed, so failures are not diagnosable.
- Runtime dependency installation mutates the user environment.
- Logic, data fetching, and rendering are tightly coupled, which blocks testing.

## Design Summary

The tool will be split into five layers:

1. CLI entrypoint for argument parsing and exit code selection.
2. Collectors for local system information such as LAN IP, IPv6, DNS, proxies, and CLI timezone.
3. Provider clients for public IP and reputation data with explicit HTTPS fallback behavior.
4. Structured result models that carry `status`, `value`, `source`, and `error`.
5. Renderers for the existing terminal table output and a new JSON output mode.

## Reliability Rules

- All network providers must use HTTPS.
- Public IP lookup must support fallback across multiple providers.
- Reputation checks must run independently from provider classification.
- Every collector must return structured status instead of hiding exceptions.
- The CLI must produce a non-zero exit code when critical checks cannot be completed.

## Compatibility

- Keep `python ip_check.py` as the documented entrypoint.
- Preserve table output as the default human-facing mode.
- Add `--json` for machine-readable output.
- Add `--verbose` to surface collector/provider failure details.

## Testing Strategy

- Unit test provider fallback behavior.
- Unit test timezone comparison rules.
- Unit test proxy environment deduplication.
- Unit test JSON output shape and exit code calculation.
- Use stdlib `unittest` plus dependency injection so tests can stub HTTP responses instead of relying on live networks.
