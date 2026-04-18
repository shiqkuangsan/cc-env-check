import unittest

from claude_check.cli import calculate_exit_code
from claude_check.models import CheckResult, DiagnosticReport


class CLITests(unittest.TestCase):
    def test_calculate_exit_code_returns_non_zero_when_critical_checks_fail(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(status="error", error="lookup failed", source="ipapi.co"),
            reputation={},
            timezone=CheckResult(status="warning", value="unknown", source="comparison"),
            warnings=["public lookup failed"],
        )

        self.assertEqual(calculate_exit_code(report), 1)

    def test_calculate_exit_code_returns_zero_for_success_and_warnings(self):
        report = DiagnosticReport(
            local={},
            public_network=CheckResult(
                status="ok",
                value={"ip": "203.0.113.10"},
                source="ipwho.is",
            ),
            reputation={},
            timezone=CheckResult(status="warning", value="offset_only_match", source="comparison"),
            warnings=[],
        )

        self.assertEqual(calculate_exit_code(report), 0)
