"""Unit tests for chainmap analyzer and authority rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from chainmap.analyzer import scan_repository

ROOT = Path(__file__).resolve().parents[1]


class AnalyzerTests(unittest.TestCase):
    def _scan_files(self, files: dict) -> object:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for rel, content in files.items():
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            return scan_repository(base)

    def test_vulnerable_example_scores_critical(self) -> None:
        report = scan_repository(ROOT / "examples" / "vulnerable-ci")
        ids = {f.rule_id for f in report.findings}
        self.assertEqual(report.rating, "CRITICAL")
        self.assertGreaterEqual(report.score, 80)
        for expected in ("CM-001", "CM-002", "CM-003", "CM-005", "CM-006", "CM-007", "CM-009", "CM-010", "CM-011", "CM-013"):
            self.assertIn(expected, ids, f"expected {expected} in {sorted(ids)}")

    def test_hardened_example_scores_zero(self) -> None:
        report = scan_repository(ROOT / "examples" / "hardened-ci")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.rating, "HARDENED")
        self.assertEqual(report.findings, [])

    def test_mutable_action_severity_scales_with_privilege(self) -> None:
        readonly = self._scan_files(
            {
                ".github/workflows/ro.yml": """
on: push
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: vendor/linter@v2
"""
            }
        )
        priv = self._scan_files(
            {
                ".github/workflows/rw.yml": """
on: push
permissions:
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: vendor/deploy@v2
"""
            }
        )
        ro_hits = [f for f in readonly.findings if f.rule_id in ("CM-003", "CM-004")]
        rw_hits = [f for f in priv.findings if f.rule_id in ("CM-003", "CM-004")]
        self.assertEqual(len(ro_hits), 1)
        self.assertEqual(ro_hits[0].rule_id, "CM-004")
        self.assertEqual(ro_hits[0].severity, "medium")
        self.assertEqual(len(rw_hits), 1)
        self.assertEqual(rw_hits[0].rule_id, "CM-003")
        self.assertEqual(rw_hits[0].severity, "critical")

    def test_checksum_verified_curl_not_flagged(self) -> None:
        report = self._scan_files(
            {
                ".github/workflows/safe.yml": """
on: push
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Install tool safely
        run: |
          curl -sSL -o tool.tgz https://example.com/tool.tgz
          echo "deadbeef  tool.tgz" | sha256sum -c -
"""
            }
        )
        self.assertNotIn("CM-009", {f.rule_id for f in report.findings})

    def test_dockerfile_skips_stage_alias_and_digest_pinned(self) -> None:
        report = self._scan_files(
            {
                "Dockerfile": """
FROM node:22@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder
FROM builder AS prod
FROM scratch
"""
            }
        )
        self.assertNotIn("CM-010", {f.rule_id for f in report.findings})

    def test_workflow_level_write_Across_multiple_jobs_flagged(self) -> None:
        report = self._scan_files(
            {
                ".github/workflows/w.yml": """
on: push
permissions:
  contents: write
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo b
"""
            }
        )
        self.assertIn("CM-008", {f.rule_id for f in report.findings})


if __name__ == "__main__":
    unittest.main()
