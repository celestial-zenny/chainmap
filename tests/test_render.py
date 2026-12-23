"""Unit tests for text, JSON, SARIF 2.1.0, and HTML renderers."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from chainmap.analyzer import scan_repository
from chainmap.render import render_html, render_json, render_sarif, render_terminal

ROOT = Path(__file__).resolve().parents[1]


class RenderTests(unittest.TestCase):
    def test_json_output_is_valid(self) -> None:
        report = scan_repository(ROOT / "examples" / "vulnerable-ci")
        parsed = json.loads(render_json(report))
        self.assertEqual(parsed["rating"], "CRITICAL")
        self.assertGreater(len(parsed["nodes"]), 0)
        self.assertGreater(len(parsed["edges"]), 0)
        self.assertGreater(len(parsed["findings"]), 0)

    def test_sarif_210_structure(self) -> None:
        report = scan_repository(ROOT / "examples" / "vulnerable-ci")
        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "chainmap")
        self.assertGreater(len(run["tool"]["driver"]["rules"]), 0)
        self.assertEqual(len(run["results"]), len(report.findings))

    def test_html_escapes_untrusted_content_and_sets_csp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wf = base / ".github" / "workflows" / "xss.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                """
name: "<script>alert(1)</script>"
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: evil/<script>@main
""",
                encoding="utf-8",
            )
            report = scan_repository(base)
            html_doc = render_html(report)
            self.assertIn("Content-Security-Policy", html_doc)
            self.assertIn("default-src 'none'", html_doc)
            self.assertNotIn("<script>alert(1)</script>", html_doc)
            self.assertNotIn("evil/<script>", html_doc)
            self.assertIn("&lt;script&gt;", html_doc)

    def test_terminal_includes_authority_graph_and_paths(self) -> None:
        report = scan_repository(ROOT / "examples" / "vulnerable-ci")
        text = render_terminal(report, no_color=True, show_graph=True)
        self.assertIn("blast-radius score", text)
        self.assertIn("authority graph", text)
        self.assertIn("trigger: pull_request_target", text)
        self.assertIn("path:", text)


if __name__ == "__main__":
    unittest.main()
