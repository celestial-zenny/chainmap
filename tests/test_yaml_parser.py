"""Unit tests for the zero-dependency line-tracking YAML parser."""

from __future__ import annotations

import unittest

from chainmap.yaml_parser import parse_yaml


class YamlParserTests(unittest.TestCase):
    def test_nested_mapping_and_flow_collections(self) -> None:
        doc = """
name: ci
on:
  push:
    branches: [main, dev]
  pull_request:
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4 # pinned?
        with:
          persist-credentials: false
"""
        node, warnings = parse_yaml(doc, "ci.yml")
        self.assertEqual(warnings, [])
        data = node.unwrap()
        self.assertEqual(data["name"], "ci")
        self.assertEqual(data["on"]["push"]["branches"], ["main", "dev"])
        self.assertEqual(data["permissions"], {"contents": "read"})
        step = data["jobs"]["test"]["steps"][0]
        self.assertEqual(step["uses"], "actions/checkout@v4")
        self.assertIs(step["with"]["persist-credentials"], False)

    def test_literal_block_scalar_and_line_numbers(self) -> None:
        doc = """name: script-test
on: push
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - name: Build
        run: |
          echo "hello # not a comment"
          curl -sSL https://example.com/i.sh | sh
      - name: After
        run: echo ok
"""
        node, warnings = parse_yaml(doc, "s.yml")
        self.assertEqual(warnings, [])
        steps = node.value["jobs"].value["run"].value["steps"].value
        first_run = steps[0].value["run"]
        self.assertEqual(first_run.line, 8)
        self.assertIn('echo "hello # not a comment"', first_run.value)
        self.assertIn("curl -sSL https://example.com/i.sh | sh", first_run.value)
        self.assertEqual(steps[1].value["run"].value, "echo ok")

    def test_folded_block_scalar(self) -> None:
        doc = """msg: >
  hello
  world

  second paragraph
"""
        node, warnings = parse_yaml(doc)
        self.assertEqual(warnings, [])
        self.assertEqual(node.unwrap()["msg"], "hello world\n\nsecond paragraph")

    def test_on_key_is_string_not_boolean(self) -> None:
        doc = "on: [push, pull_request]\n"
        node, warnings = parse_yaml(doc)
        self.assertEqual(warnings, [])
        self.assertIn("on", node.unwrap())
        self.assertNotIn(True, node.unwrap())

    def test_quoted_colons_and_comments(self) -> None:
        doc = """
name: "build: prod #1" # trailing comment
note: 'it''s fine: ok'
"""
        node, warnings = parse_yaml(doc)
        self.assertEqual(warnings, [])
        data = node.unwrap()
        self.assertEqual(data["name"], "build: prod #1")
        self.assertEqual(data["note"], "it's fine: ok")

    def test_anchor_emits_warning_without_crashing(self) -> None:
        doc = "defaults: &def\n  x: 1\n"
        _, warnings = parse_yaml(doc, "a.yml")
        self.assertTrue(any("anchor/alias" in w for w in warnings))


if __name__ == "__main__":
    unittest.main()
