"""Data models for the transitive CI/CD authority graph and scan findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER: List[str] = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
SEVERITY_RANK: Dict[str, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
SEVERITY_WEIGHT: Dict[str, int] = {
    CRITICAL: 32,
    HIGH: 18,
    MEDIUM: 5,
    LOW: 1,
    INFO: 0,
}


@dataclass(frozen=True)
class GraphNode:
    """A node in the repository's CI/CD authority graph."""

    node_id: str
    kind: str  # trigger | workflow | job | permission | secret | action | reusable_workflow | image | env
    label: str
    detail: str = ""
    mutable: bool = False
    privileged: bool = False


@dataclass(frozen=True)
class GraphEdge:
    """A directed authority or execution edge."""

    source: str
    target: str
    relation: str  # triggers | defines | grants | reads | executes | calls | builds | gated_by


@dataclass
class Finding:
    """A single security or governance finding with exact source location."""

    rule_id: str
    severity: str
    confidence: str  # high | medium | low
    detection: str  # structural | heuristic
    title: str
    detail: str
    fix: str
    path: str
    line: int = 1
    chain: List[str] = field(default_factory=list)
    cwe: Optional[str] = None

    def to_dict(self) -> dict:
        data = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "detection": self.detection,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
            "path": self.path,
            "line": self.line,
            "chain": self.chain,
        }
        if self.cwe:
            data["cwe"] = self.cwe
        return data


@dataclass
class JobSummary:
    """Parsed authority summary for a single workflow job."""

    job_id: str
    workflow_path: str
    line: int
    permissions: Dict[str, str] = field(default_factory=dict)
    permissions_inherited: bool = False
    secrets: List[str] = field(default_factory=list)
    environment: Optional[str] = None
    actions: List[dict] = field(default_factory=list)
    reusable_calls: List[dict] = field(default_factory=list)
    runs: List[dict] = field(default_factory=list)


@dataclass
class WorkflowSummary:
    """Parsed summary for a GitHub Actions workflow file."""

    name: str
    path: str
    triggers: List[str] = field(default_factory=list)
    trigger_lines: Dict[str, int] = field(default_factory=dict)
    permissions: Dict[str, str] = field(default_factory=dict)
    permissions_mode: str = "unspecified"  # explicit | read-all | write-all | empty | unspecified
    permissions_line: int = 1
    jobs: List[JobSummary] = field(default_factory=list)


@dataclass
class RepoReport:
    """Complete analysis report for a scanned repository."""

    repo_root: str
    workflows: List[WorkflowSummary] = field(default_factory=list)
    dockerfiles: List[str] = field(default_factory=list)
    has_codeowners: bool = False
    has_dependabot_actions: bool = False
    nodes: List[GraphNode] = field(default_factory=list)
    edges: List[GraphEdge] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0 = minimal blast radius, 100 = maximal unmitigated authority risk."""
        # Deduplicate repeated identical rules within the score slightly so one repo
        # with 10 unpinned read-only actions doesn't trivially max out like a pwn request.
        per_rule_counts: Dict[str, int] = {}
        total = 0.0
        for finding in self.findings:
            count = per_rule_counts.get(finding.rule_id, 0) + 1
            per_rule_counts[finding.rule_id] = count
            base = SEVERITY_WEIGHT.get(finding.severity, 0)
            # First hit counts full weight; repeats of the same rule taper so
            # ten read-only checkouts never outweigh a single pwn request.
            if finding.severity in (CRITICAL, HIGH):
                factor = 1.0 if count <= 2 else (0.5 if count <= 5 else 0.2)
            else:
                factor = 1.0 if count == 1 else (0.4 if count <= 3 else 0.15)
            total += base * factor
        return min(100, round(total))

    @property
    def rating(self) -> str:
        s = self.score
        if s == 0:
            return "HARDENED"
        if s <= 15:
            return "LOW"
        if s <= 35:
            return "MODERATE"
        if s <= 65:
            return "ELEVATED"
        return "CRITICAL"

    def counts(self) -> Dict[str, int]:
        out = {sev: 0 for sev in SEVERITY_ORDER}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "repo_root": self.repo_root,
            "score": self.score,
            "rating": self.rating,
            "summary": {
                "workflows": len(self.workflows),
                "dockerfiles": len(self.dockerfiles),
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "has_codeowners": self.has_codeowners,
                "has_dependabot_actions": self.has_dependabot_actions,
                "counts": self.counts(),
            },
            "nodes": [
                {
                    "id": n.node_id,
                    "kind": n.kind,
                    "label": n.label,
                    "detail": n.detail,
                    "mutable": n.mutable,
                    "privileged": n.privileged,
                }
                for n in self.nodes
            ],
            "edges": [
                {"source": e.source, "target": e.target, "relation": e.relation}
                for e in self.edges
            ],
            "findings": [f.to_dict() for f in self.findings],
            "warnings": self.warnings,
        }
