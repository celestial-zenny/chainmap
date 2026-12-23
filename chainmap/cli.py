"""Command-line interface for chainmap."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .analyzer import scan_repository
from .models import SEVERITY_ORDER, SEVERITY_RANK
from .render import render_html, render_json, render_sarif, render_terminal, render_tree


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chainmap",
        description="Map the transitive CI/CD & supply-chain authority graph of a repository.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan a repository for transitive CI/CD authority risks.")
    scan_p.add_argument("path", nargs="?", default=".", help="Path to repository root (default: .)")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "sarif", "html"),
        default="text",
        help="Output format (default: text)",
    )
    scan_p.add_argument("--output", "-o", help="Write report to a file instead of stdout")
    scan_p.add_argument(
        "--fail-on",
        choices=tuple(SEVERITY_ORDER),
        default=None,
        help="Exit with code 1 if any finding is at or above this severity",
    )
    scan_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude a relative directory or glob pattern (repeatable, e.g. --exclude examples)",
    )
    scan_p.add_argument("--no-graph", action="store_true", help="Omit the authority tree in text output")
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    graph_p = sub.add_parser("graph", help="Print only the transitive authority graph.")
    graph_p.add_argument("path", nargs="?", default=".", help="Path to repository root (default: .)")
    graph_p.add_argument("--format", choices=("tree", "json"), default="tree")
    graph_p.add_argument("--exclude", action="append", default=[], help="Exclude a relative directory or glob")
    graph_p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    sub.add_parser("version", help="Print chainmap version.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "version":
        print(f"chainmap {__version__}")
        return 0

    try:
        report = scan_repository(args.path, exclude=getattr(args, "exclude", None))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "graph":
        if args.format == "json":
            output = render_json(report)
        else:
            output = render_tree(report, use_color=(not args.no_color and sys.stdout.isatty())) + "\n"
        sys.stdout.write(output)
        return 0

    if args.format == "json":
        output = render_json(report)
    elif args.format == "sarif":
        output = render_sarif(report)
    elif args.format == "html":
        output = render_html(report)
    else:
        output = render_terminal(report, no_color=args.no_color, show_graph=not args.no_graph)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 99) <= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
