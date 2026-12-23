"""Repository scanner that builds the transitive CI/CD authority graph."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .models import (
    SEVERITY_RANK,
    Finding,
    GraphEdge,
    GraphNode,
    JobSummary,
    RepoReport,
    WorkflowSummary,
)
from .rules import (
    evaluate_dockerfile,
    evaluate_governance,
    evaluate_workflow,
    extract_secret_refs,
    is_pinned_ref,
    job_write_scopes,
    split_uses,
)
from .yaml_parser import YamlNode, parse_yaml

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}


def _unwrap_node(node: Optional[YamlNode]) -> object:
    return node.unwrap() if isinstance(node, YamlNode) else node


def _parse_triggers(on_node: Optional[YamlNode]) -> Tuple[List[str], Dict[str, int]]:
    triggers: List[str] = []
    lines: Dict[str, int] = {}
    if on_node is None:
        return triggers, lines
    val = on_node.value
    if isinstance(val, str):
        triggers.append(val)
        lines[val] = on_node.line
    elif isinstance(val, list):
        for item in val:
            raw = _unwrap_node(item)
            if isinstance(raw, str):
                triggers.append(raw)
                lines[raw] = item.line if isinstance(item, YamlNode) else on_node.line
    elif isinstance(val, dict):
        for key, child in val.items():
            triggers.append(str(key))
            lines[str(key)] = child.line if isinstance(child, YamlNode) else on_node.line
    return triggers, lines


def _parse_permissions(perm_node: Optional[YamlNode]) -> Tuple[Dict[str, str], str, int]:
    if perm_node is None:
        return {}, "unspecified", 1
    line = perm_node.line
    val = perm_node.value
    if isinstance(val, str):
        if val == "read-all":
            return {}, "read-all", line
        if val == "write-all":
            return {}, "write-all", line
        return {}, "unspecified", line
    if isinstance(val, dict):
        if not val:
            return {}, "empty", line
        out: Dict[str, str] = {}
        for k, v in val.items():
            unwrapped = _unwrap_node(v)
            if isinstance(unwrapped, str):
                out[str(k)] = unwrapped
        return out, "explicit", line
    return {}, "unspecified", line


def _parse_environment(env_node: Optional[YamlNode]) -> Optional[str]:
    if env_node is None:
        return None
    val = _unwrap_node(env_node)
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        name = val.get("name")
        if isinstance(name, str):
            return name
    return None


def _parse_workflow(rel_path: str, text: str) -> Tuple[WorkflowSummary, List[str]]:
    root, warnings = parse_yaml(text, path=rel_path)
    if not isinstance(root.value, dict):
        warnings.append(f"{rel_path}:1: workflow root is not a mapping")
        return WorkflowSummary(name=Path(rel_path).stem, path=rel_path), warnings

    data: Dict[str, YamlNode] = root.value
    name_val = _unwrap_node(data.get("name"))
    wf_name = str(name_val) if name_val else Path(rel_path).stem
    triggers, trigger_lines = _parse_triggers(data.get("on"))
    wf_perms, wf_mode, wf_perm_line = _parse_permissions(data.get("permissions"))

    wf = WorkflowSummary(
        name=wf_name,
        path=rel_path,
        triggers=triggers,
        trigger_lines=trigger_lines,
        permissions=wf_perms,
        permissions_mode=wf_mode,
        permissions_line=wf_perm_line,
    )

    jobs_node = data.get("jobs")
    if isinstance(jobs_node, YamlNode) and isinstance(jobs_node.value, dict):
        for job_id, job_node in jobs_node.value.items():
            if not isinstance(job_node, YamlNode) or not isinstance(job_node.value, dict):
                continue
            jdata: Dict[str, YamlNode] = job_node.value
            if "permissions" in jdata:
                j_perms, j_mode, _ = _parse_permissions(jdata.get("permissions"))
                if j_mode == "write-all":
                    j_perms = {"__all__": "write-all"}
                inherited = False
            else:
                j_perms = dict(wf_perms)
                inherited = True

            # Scan the job's unwrapped structure for any `secrets.NAME` references.
            raw_job_text = repr(_unwrap_node(job_node))
            secrets = extract_secret_refs(raw_job_text)
            job = JobSummary(
                job_id=str(job_id),
                workflow_path=rel_path,
                line=job_node.line,
                permissions=j_perms,
                permissions_inherited=inherited,
                secrets=secrets,
                environment=_parse_environment(jdata.get("environment")),
            )

            # Job-level reusable workflow call (`uses: org/repo/.github/workflows/x.yml@ref`)
            job_uses_node = jdata.get("uses")
            if job_uses_node is not None:
                uses_val = _unwrap_node(job_uses_node)
                if isinstance(uses_val, str):
                    secrets_node = jdata.get("secrets")
                    secrets_val = _unwrap_node(secrets_node)
                    job.reusable_calls.append(
                        {
                            "uses": uses_val,
                            "line": job_uses_node.line,
                            "secrets_inherit": secrets_val == "inherit",
                        }
                    )

            steps_node = jdata.get("steps")
            if isinstance(steps_node, YamlNode) and isinstance(steps_node.value, list):
                for step_node in steps_node.value:
                    if not isinstance(step_node, YamlNode) or not isinstance(step_node.value, dict):
                        continue
                    sdata: Dict[str, YamlNode] = step_node.value
                    uses_node = sdata.get("uses")
                    if uses_node is not None:
                        uses_val = _unwrap_node(uses_node)
                        if isinstance(uses_val, str):
                            with_val = _unwrap_node(sdata.get("with"))
                            job.actions.append(
                                {
                                    "uses": uses_val,
                                    "line": uses_node.line,
                                    "with": with_val if isinstance(with_val, dict) else {},
                                }
                            )
                    run_node = sdata.get("run")
                    if run_node is not None:
                        run_val = _unwrap_node(run_node)
                        if isinstance(run_val, str):
                            job.runs.append({"run": run_val, "line": run_node.line})

            wf.jobs.append(job)

    return wf, warnings


def _check_dependabot_actions(root: Path) -> bool:
    for candidate in (".github/dependabot.yml", ".github/dependabot.yaml"):
        path = root / candidate
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "github-actions" in text:
                return True
    return False


def _has_codeowners(root: Path) -> bool:
    return any((root / p).is_file() for p in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"))


def _add_node(nodes_map: Dict[str, GraphNode], node: GraphNode) -> str:
    nodes_map.setdefault(node.node_id, node)
    return node.node_id


def _build_graph(
    report: RepoReport,
    docker_images: List[Tuple[str, List[dict]]],
) -> Tuple[List[GraphNode], List[GraphEdge]]:
    nodes_map: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    seen_edges = set()

    def add_edge(src: str, dst: str, rel: str) -> None:
        key = (src, dst, rel)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(GraphEdge(src, dst, rel))

    for wf in report.workflows:
        wf_id = _add_node(
            nodes_map,
            GraphNode(f"wf:{wf.path}", "workflow", wf.name, detail=wf.path),
        )
        for trig in wf.triggers:
            trig_id = _add_node(
                nodes_map,
                GraphNode(
                    f"trig:{trig}",
                    "trigger",
                    trig,
                    privileged=(trig == "pull_request_target"),
                ),
            )
            add_edge(trig_id, wf_id, "triggers")

        for job in wf.jobs:
            writes = job_write_scopes(wf, job)
            is_priv = bool(writes) or bool(job.secrets)
            job_id = _add_node(
                nodes_map,
                GraphNode(
                    f"job:{wf.path}:{job.job_id}",
                    "job",
                    job.job_id,
                    detail=f"{wf.path}:{job.line}",
                    privileged=is_priv,
                ),
            )
            add_edge(wf_id, job_id, "defines")

            for scope in writes:
                perm_id = _add_node(
                    nodes_map,
                    GraphNode(f"perm:{scope}", "permission", scope, privileged=True),
                )
                add_edge(job_id, perm_id, "grants")

            for secret in job.secrets:
                sec_id = _add_node(
                    nodes_map,
                    GraphNode(f"secret:{secret}", "secret", f"secrets.{secret}", privileged=True),
                )
                add_edge(job_id, sec_id, "reads")

            if job.environment:
                env_id = _add_node(
                    nodes_map,
                    GraphNode(f"env:{job.environment}", "env", f"env:{job.environment}"),
                )
                add_edge(job_id, env_id, "gated_by")

            for act in job.actions:
                target, ref = split_uses(act["uses"])
                mutable = not target.startswith("./") and (not ref or not is_pinned_ref(ref))
                act_id = _add_node(
                    nodes_map,
                    GraphNode(
                        f"act:{act['uses']}",
                        "action",
                        act["uses"],
                        detail="SHA-pinned" if not mutable and not target.startswith("./") else ("local" if target.startswith("./") else "mutable ref"),
                        mutable=mutable,
                        privileged=is_priv and mutable,
                    ),
                )
                add_edge(job_id, act_id, "executes")

            for call in job.reusable_calls:
                target, ref = split_uses(call["uses"])
                mutable = not target.startswith("./") and (not ref or not is_pinned_ref(ref))
                call_id = _add_node(
                    nodes_map,
                    GraphNode(
                        f"rwf:{call['uses']}",
                        "reusable_workflow",
                        call["uses"],
                        detail="secrets: inherit" if call.get("secrets_inherit") else "",
                        mutable=mutable,
                        privileged=bool(call.get("secrets_inherit")) or (is_priv and mutable),
                    ),
                )
                add_edge(job_id, call_id, "calls")

    for rel_path, images in docker_images:
        df_id = _add_node(nodes_map, GraphNode(f"df:{rel_path}", "workflow", rel_path, detail="Dockerfile"))
        for img in images:
            im_id = _add_node(
                nodes_map,
                GraphNode(
                    f"img:{img['image']}",
                    "image",
                    img["image"],
                    detail="digest-pinned" if img["pinned"] else "floating tag",
                    mutable=not img["pinned"],
                ),
            )
            add_edge(df_id, im_id, "builds")

    return list(nodes_map.values()), edges


def _is_excluded(rel_path: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        norm = pat.strip().strip("/")
        if not norm:
            continue
        if rel_path == norm or rel_path.startswith(norm + "/") or fnmatch.fnmatch(rel_path, norm):
            return True
    return False


def scan_repository(
    target_path: str | Path,
    exclude: Optional[Sequence[str]] = None,
) -> RepoReport:
    """Scan a local repository and return its transitive authority graph and findings."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    patterns = list(exclude or ())

    report = RepoReport(
        repo_root=str(root),
        has_codeowners=_has_codeowners(root),
        has_dependabot_actions=_check_dependabot_actions(root),
    )

    # 1. GitHub Actions workflows
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        wf_files = sorted(
            p for p in wf_dir.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml")
        )
        for wf_file in wf_files:
            rel = wf_file.relative_to(root).as_posix()
            if _is_excluded(rel, patterns):
                continue
            try:
                text = wf_file.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                report.warnings.append(f"{rel}: could not read file ({exc})")
                continue
            wf, warns = _parse_workflow(rel, text)
            report.warnings.extend(warns)
            report.workflows.append(wf)
            report.findings.extend(evaluate_workflow(wf))

    # 2. Dockerfiles
    docker_images: List[Tuple[str, List[dict]]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if fn == "Dockerfile" or fn.startswith("Dockerfile."):
                fp = Path(dirpath) / fn
                rel = fp.relative_to(root).as_posix()
                if _is_excluded(rel, patterns):
                    continue
                try:
                    text = fp.read_text(encoding="utf-8", errors="ignore")
                except OSError as exc:
                    report.warnings.append(f"{rel}: could not read file ({exc})")
                    continue
                report.dockerfiles.append(rel)
                images, df_findings = evaluate_dockerfile(rel, text)
                docker_images.append((rel, images))
                report.findings.extend(df_findings)

    # 3. Repository governance checks
    report.findings.extend(
        evaluate_governance(
            has_codeowners=report.has_codeowners,
            has_dependabot_actions=report.has_dependabot_actions,
            has_workflows=bool(report.workflows),
        )
    )

    # Sort findings by severity, then path, then line number.
    report.findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.path, f.line, f.rule_id))
    report.nodes, report.edges = _build_graph(report, docker_images)
    return report
