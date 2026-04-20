from __future__ import annotations

import concurrent.futures
import json
import socket
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from checker import compare as compare_module
from checker import history as history_module
from checker.models import CheckResult, DiagnosticReport, Finding
from checker.providers import URLJSONClient
from checker.renderers import render_markdown


def _minimal_report(**overrides):
    defaults = dict(
        local={"lan_ip": CheckResult(status="ok", value="192.168.1.2", source="socket")},
        public_network=CheckResult(
            status="ok",
            value={"ip": "1.2.3.4", "country": "United States"},
            source="ipapi.co",
        ),
        reputation={},
        timezone=CheckResult(status="ok", value="match", source="comparison"),
        metadata={"platform": "Test", "python": "3.x", "generated_at": "2026-04-19T00:00:00+00:00"},
        summary="✅ 环境良好",
    )
    defaults.update(overrides)
    return DiagnosticReport(**defaults)


class MarkdownRendererTests(unittest.TestCase):
    def test_markdown_contains_heading_table_and_summary(self):
        report = _minimal_report()
        md = render_markdown(report)
        self.assertIn("# IP & 环境检测工具", md)
        self.assertIn("| --- | --- |", md)
        self.assertIn("Summary", md)

    def test_markdown_lang_en(self):
        report = _minimal_report()
        md = render_markdown(report, lang="en")
        self.assertIn("# IP & Environment Check", md)

    def test_markdown_escapes_pipe_in_values(self):
        report = _minimal_report(
            local={
                "lan_ip": CheckResult(status="ok", value="a|b", source="socket"),
            }
        )
        md = render_markdown(report)
        self.assertIn("a\\|b", md)

    def test_markdown_includes_findings(self):
        report = _minimal_report(
            findings=[Finding(severity="critical", title="X", advice="Y", related=[])]
        )
        md = render_markdown(report)
        self.assertIn("优先处理建议", md)
        self.assertIn("**X**", md)


class CompareTests(unittest.TestCase):
    def test_identical_yields_no_diff(self):
        a = {"k": {"v": 1}}
        self.assertEqual(compare_module.diff_payloads(a, a), [])

    def test_detects_value_change(self):
        a = {"public_network": {"value": {"ip": "1.1.1.1"}}}
        b = {"public_network": {"value": {"ip": "2.2.2.2"}}}
        changes = compare_module.diff_payloads(a, b)
        self.assertEqual(len(changes), 1)
        key, lv, rv = changes[0]
        self.assertEqual(key, "public_network.value.ip")
        self.assertEqual(lv, "1.1.1.1")
        self.assertEqual(rv, "2.2.2.2")

    def test_compare_files(self):
        with TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.json"
            b = Path(tmp) / "b.json"
            a.write_text(json.dumps({"x": 1}), encoding="utf-8")
            b.write_text(json.dumps({"x": 2}), encoding="utf-8")
            result = compare_module.compare_files(str(a), str(b))
        self.assertIn("x", result)
        self.assertIn("1", result)
        self.assertIn("2", result)


class HistoryTests(unittest.TestCase):
    def test_append_and_load(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.jsonl"
            payload = {
                "metadata": {"generated_at": "2026-04-19T00:00:00+00:00"},
                "summary": "✅ ok",
                "public_network": {"value": {"ip": "1.2.3.4", "country": "US"}},
                "findings": [{"severity": "warning", "title": "X"}],
            }
            history_module.append_entry(payload, path=path)
            history_module.append_entry(payload, path=path)
            entries = history_module.load_entries(path=path)
            self.assertEqual(len(entries), 2)
            rendered = history_module.render_history(entries)
            self.assertIn("1.2.3.4", rendered)
            self.assertIn("✅", rendered)

    def test_load_empty_file(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "nope.jsonl"
            self.assertEqual(history_module.load_entries(path=path), [])


class ForceFamilyThreadSafetyTests(unittest.TestCase):
    def test_global_getaddrinfo_not_monkey_patched(self):
        original = socket.getaddrinfo
        client = URLJSONClient(force_family=socket.AF_INET)
        with mock.patch.object(client, "_get_text_forced_family", return_value='{"ok": true}'):
            client.get_json("https://example.test/")
        self.assertIs(socket.getaddrinfo, original)

    def test_parallel_forced_and_unforced_do_not_interfere(self):
        original = socket.getaddrinfo
        barrier = threading.Barrier(4)

        def forced_call():
            barrier.wait()
            client = URLJSONClient(force_family=socket.AF_INET)
            with mock.patch.object(
                client, "_get_text_forced_family", return_value='{"forced": true}'
            ):
                return client.get_json("https://example.test/")

        def unforced_call():
            barrier.wait()
            client = URLJSONClient()
            with mock.patch("urllib.request.urlopen") as m_open:
                ctx = mock.MagicMock()
                ctx.__enter__.return_value.read.return_value = b'{"unforced":true}'
                ctx.__enter__.return_value.headers.get_content_charset.return_value = "utf-8"
                m_open.return_value = ctx
                return client.get_json("https://example.test/")

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(forced_call) for _ in range(2)] + [
                pool.submit(unforced_call) for _ in range(2)
            ]
            for f in futs:
                f.result(timeout=5)
        self.assertIs(socket.getaddrinfo, original)


if __name__ == "__main__":
    unittest.main()
