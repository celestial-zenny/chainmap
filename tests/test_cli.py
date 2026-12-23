"""End-to-end CLI tests for chainmap."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from chainmap.cli import main

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_version(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["version"])
        self.assertEqual(code, 0)
        self.assertIn("chainmap", buf.getvalue())

    def test_fail_on_threshold(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(ROOT / "examples" / "vulnerable-ci"), "--fail-on", "critical", "--no-color"])
        self.assertEqual(code, 1)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            code2 = main(["scan", str(ROOT / "examples" / "hardened-ci"), "--fail-on", "low", "--no-color"])
        self.assertEqual(code2, 0)

    def test_output_file_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            code = main(["scan", str(ROOT / "examples" / "vulnerable-ci"), "--format", "json", "-o", str(out)])
            self.assertEqual(code, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("findings", data)

        code_missing = main(["scan", str(ROOT / "does-not-exist")])
        self.assertEqual(code_missing, 2)

    def test_graph_subcommand(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["graph", str(ROOT / "examples" / "hardened-ci"), "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("actions/checkout@", buf.getvalue())

    def test_exclude_flag_skips_fixtures(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", str(ROOT), "--exclude", "examples", "--fail-on", "low", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("HARDENED", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
