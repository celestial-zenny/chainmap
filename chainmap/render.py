"""Output renderers for chainmap: terminal, JSON, SARIF 2.1.0, and self-contained HTML."""

from __future__ import annotations

import html
import json
import sys
from pathlib import Path
from typing import Dict, List

from . import __version__
from .models import CRITICAL, HIGH, INFO, LOW, MEDIUM, GraphEdge, GraphNode, RepoReport
from .rules import RULE_DOCS

_COLORS = {
    CRITICAL: "\033[1;91m",
    HIGH: "\033[91m",
    MEDIUM: "\033[93m",
    LOW: "\033[96m",
    INFO: "\033[90m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

_SARIF_LEVEL = {
    CRITICAL: "error",
    HIGH: "error",
    MEDIUM: "warning",
    LOW: "note",
    INFO: "note",
}


def _should_color(no_color: bool) -> bool:
    if no_color:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _c(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_RESET}" if use_color else text


def render_tree(report: RepoReport, use_color: bool = False) -> str:
    """Render the directed authority graph as a crisp Unicode tree."""
    nodes: Dict[str, GraphNode] = {n.node_id: n for n in report.nodes}
    outgoing: Dict[str, List[GraphEdge]] = {}
    for edge in report.edges:
        outgoing.setdefault(edge.source, []).append(edge)

    roots = [n for n in report.nodes if n.kind == "trigger"]
    docker_roots = [n for n in report.nodes if n.kind == "workflow" and n.detail == "Dockerfile"]
    lines: List[str] = []

    def label_for(node: GraphNode) -> str:
        text = node.label
        tags: List[str] = []
        if node.mutable:
            tags.append("mutable")
        if node.privileged and node.kind in ("trigger", "action", "reusable_workflow"):
            tags.append("PRIVILEGED")
        if node.detail == "SHA-pinned":
            tags.append("pinned")
        if node.detail == "digest-pinned":
            tags.append("pinned")
        if node.detail == "secrets: inherit":
            tags.append("secrets: inherit")
        suffix = f"  [{', '.join(tags)}]" if tags else ""
        rendered = f"{text}{suffix}"
        if node.privileged and node.mutable:
            return _c(rendered, _COLORS[CRITICAL], use_color)
        if node.mutable:
            return _c(rendered, _COLORS[MEDIUM], use_color)
        if node.privileged:
            return _c(rendered, _COLORS[HIGH], use_color)
        return rendered

    def walk(node_id: str, prefix: str, seen: set) -> None:
        edges = outgoing.get(node_id, [])
        for idx, edge in enumerate(edges):
            is_last = idx == len(edges) - 1
            branch = "└── " if is_last else "├── "
            next_prefix = prefix + ("    " if is_last else "│   ")
            child = nodes.get(edge.target)
            if child is None:
                continue
            rel = _c(edge.relation, _DIM, use_color)
            lines.append(f"{prefix}{branch}{rel} → {label_for(child)}")
            if child.node_id not in seen and child.kind in ("workflow", "job"):
                walk(child.node_id, next_prefix, seen | {child.node_id})

    for root in roots:
        lines.append(_c(f"trigger: {root.label}", _BOLD, use_color))
        walk(root.node_id, "", {root.node_id})
        lines.append("")

    for root in docker_roots:
        lines.append(_c(f"container: {root.label}", _BOLD, use_color))
        walk(root.node_id, "", {root.node_id})
        lines.append("")

    if not lines:
        return "(no workflows or Dockerfiles discovered)"
    return "\n".join(lines).rstrip()


def render_terminal(report: RepoReport, no_color: bool = False, show_graph: bool = True) -> str:
    """Render a human-readable terminal capability report."""
    use_color = _should_color(no_color)
    repo_name = Path(report.repo_root).name
    rating_color = _COLORS[CRITICAL] if report.score > 65 else (
        _COLORS[HIGH] if report.score > 35 else (
            _COLORS[MEDIUM] if report.score > 15 else _COLORS[LOW]
        )
    )
    counts = report.counts()
    out: List[str] = [
        _c(f"chainmap {__version__} · {repo_name}", _BOLD, use_color),
        f"  {len(report.workflows)} workflow(s) · {len(report.dockerfiles)} Dockerfile(s) · "
        f"{len(report.nodes)} graph nodes · {len(report.edges)} edges",
        "",
        f"  {_c(report.rating, rating_color + _BOLD, use_color)}  "
        f"blast-radius score {report.score}/100  "
        f"(crit {counts[CRITICAL]} · high {counts[HIGH]} · med {counts[MEDIUM]} · low {counts[LOW]} · info {counts[INFO]})",
        "",
        "  Note: This maps holder capability and mutable trust edges — not intent.",
        "",
    ]

    if report.findings:
        out.append(_c("findings", _BOLD, use_color))
        for f in report.findings:
            sev_badge = _c(f"{f.severity:<8}", _COLORS.get(f.severity, ""), use_color)
            meta = _c(f"{f.rule_id} · {f.detection}/{f.confidence}", _DIM, use_color)
            out.append(f"  {sev_badge}  {meta}  {f.title}")
            out.append(f"            {f.path}:{f.line}")
            if f.chain:
                out.append(f"            path: {' → '.join(f.chain)}")
            out.append(f"            fix:  {f.fix}")
            out.append("")
    else:
        out.append("  No findings. Pipeline privileges and trust edges look tightly constrained.")
        out.append("")

    if show_graph:
        out.append(_c("authority graph", _BOLD, use_color))
        for line in render_tree(report, use_color=use_color).splitlines():
            out.append(f"  {line}")
        out.append("")

    if report.warnings:
        out.append(_c("warnings", _BOLD, use_color))
        for w in report.warnings:
            out.append(f"  ! {w}")
        out.append("")

    return "\n".join(out).rstrip() + "\n"


def render_json(report: RepoReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_sarif(report: RepoReport) -> str:
    """Render findings in SARIF 2.1.0 format for GitHub Code Scanning."""
    used_rules = sorted({f.rule_id for f in report.findings})
    rules = []
    for rid in used_rules:
        title, cwe = RULE_DOCS.get(rid, (rid, None))
        entry: dict = {
            "id": rid,
            "shortDescription": {"text": title},
            "help": {"text": title},
        }
        if cwe:
            entry["properties"] = {"tags": ["security", "supply-chain", cwe]}
        rules.append(entry)

    results = []
    for f in report.findings:
        msg = f.title
        if f.chain:
            msg += f" | path: {' -> '.join(f.chain)}"
        msg += f" | fix: {f.fix}"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "confidence": f.confidence,
                    "detection": f.detection,
                    "severity": f.severity,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "chainmap",
                        "version": __version__,
                        "informationUri": "https://github.com/celestial-zenny/chainmap",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_html(report: RepoReport) -> str:
    """Render a self-contained HTML report with no external resources or scripts."""
    esc = html.escape
    repo_name = esc(Path(report.repo_root).name)
    counts = report.counts()
    tree_text = esc(render_tree(report, use_color=False))

    badge_colors = {
        CRITICAL: ("#fee2e2", "#991b1b"),
        HIGH: ("#ffedd5", "#9a3412"),
        MEDIUM: ("#fef9c3", "#854d0e"),
        LOW: ("#e0f2fe", "#075985"),
        INFO: ("#f1f5f9", "#475569"),
    }

    rows = []
    for f in report.findings:
        bg, fg = badge_colors.get(f.severity, ("#f1f5f9", "#334155"))
        chain_html = ""
        if f.chain:
            chain_html = f'<div class="chain">Path: {esc(" → ".join(f.chain))}</div>'
        rows.append(
            f"""
            <article class="finding">
              <div class="finding-head">
                <span class="badge" style="background:{bg};color:{fg}">{esc(f.severity.upper())}</span>
                <span class="meta">{esc(f.rule_id)} · {esc(f.detection)}/{esc(f.confidence)}</span>
                <span class="loc">{esc(f.path)}:{f.line}</span>
              </div>
              <h3>{esc(f.title)}</h3>
              <p>{esc(f.detail)}</p>
              {chain_html}
              <p class="fix"><strong>Fix:</strong> {esc(f.fix)}</p>
            </article>
            """
        )

    findings_html = "\n".join(rows) if rows else '<p class="empty">No findings detected.</p>'
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>chainmap report — {repo_name}</title>
  <style>
    :root {{ color-scheme: dark; --bg: #0c1117; --card: #151c24; --line: #273240; --ink: #e6edf3; --muted: #8b9bb0; --accent: #5eead4; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; }}
    main {{ max-width: 960px; margin: 0 auto; padding: 32px 20px 56px; }}
    header {{ border-bottom: 1px solid var(--line); padding-bottom: 20px; margin-bottom: 24px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 16px; align-items: end; }}
    h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
    .sub {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
    .scorebox {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 12px 18px; text-align: right; }}
    .score {{ font-size: 1.75rem; font-weight: 700; color: var(--accent); }}
    .stats {{ display: flex; gap: 10px; flex-wrap: wrap; margin: 16px 0 28px; }}
    .pill {{ background: var(--card); border: 1px solid var(--line); border-radius: 999px; padding: 5px 12px; font-size: 0.82rem; color: var(--muted); }}
    .finding {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; margin-bottom: 12px; }}
    .finding-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px; font-size: 0.8rem; }}
    .badge {{ border-radius: 6px; padding: 2px 8px; font-weight: 700; letter-spacing: 0.04em; }}
    .meta {{ color: var(--muted); font-family: ui-monospace, SFMono-Regular, monospace; }}
    .loc {{ margin-left: auto; color: var(--accent); font-family: ui-monospace, SFMono-Regular, monospace; }}
    h3 {{ margin: 0 0 6px; font-size: 1rem; }}
    p {{ margin: 6px 0; color: #c9d4e0; font-size: 0.92rem; }}
    .chain {{ margin: 8px 0; padding: 8px 10px; background: #0f161e; border: 1px solid var(--line); border-radius: 6px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.8rem; color: #a5f3fc; overflow-x: auto; }}
    .fix {{ color: #d1fae5; }}
    pre {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.82rem; line-height: 1.55; color: #cbd5e1; }}
    h2 {{ margin: 32px 0 12px; font-size: 1.15rem; }}
    .empty {{ color: var(--muted); }}
    footer {{ margin-top: 36px; font-size: 0.8rem; color: var(--muted); }}
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>chainmap · {repo_name}</h1>
        <div class="sub">Transitive CI/CD &amp; supply-chain authority report (v{esc(__version__)})</div>
      </div>
      <div class="scorebox">
        <div class="score">{report.score}/100</div>
        <div class="sub">{esc(report.rating)} blast radius</div>
      </div>
    </header>
    <section class="stats">
      <span class="pill">{len(report.workflows)} workflow(s)</span>
      <span class="pill">{len(report.dockerfiles)} Dockerfile(s)</span>
      <span class="pill">{len(report.nodes)} nodes / {len(report.edges)} edges</span>
      <span class="pill">critical: {counts[CRITICAL]}</span>
      <span class="pill">high: {counts[HIGH]}</span>
      <span class="pill">medium: {counts[MEDIUM]}</span>
      <span class="pill">low: {counts[LOW]}</span>
    </section>
    <h2>Findings</h2>
    {findings_html}
    <h2>Authority Graph</h2>
    <pre>{tree_text}</pre>
    <footer>Generated locally by chainmap {esc(__version__)}. Capability map only — not a verdict on intent.</footer>
  </main>
</body>
</html>
"""
