"""Security and supply-chain rule evaluators for CI/CD authority graphs."""

from __future__ import annotations

import re
from typing import List, Set

from .models import CRITICAL, HIGH, INFO, LOW, MEDIUM, Finding, JobSummary, WorkflowSummary

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SENSITIVE_WRITE_SCOPES: Set[str] = {
    "contents",
    "packages",
    "id-token",
    "actions",
    "security-events",
    "deployments",
    "pages",
    "attestations",
    "pull-requests",
    "issues",
}
RELEASE_TRIGGERS: Set[str] = {"release", "workflow_dispatch", "registry_package"}
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.issue\.(?:title|body)|"
    r"github\.event\.pull_request\.(?:title|body|head\.(?:ref|label))|"
    r"github\.event\.comment\.body|"
    r"github\.event\.review\.body|"
    r"github\.event\.review_comment\.body|"
    r"github\.event\.discussion\.(?:title|body)|"
    r"github\.event\.pages\[\d+\]\.page_name|"
    r"github\.event\.commits\[[^\]]+\]\.(?:message|author\.(?:name|email))|"
    r"github\.event\.head_commit\.(?:message|author\.(?:name|email))|"
    r"github\.head_ref"
    r")\s*\}\}"
)
UNTRUSTED_REF_RE = re.compile(
    r"(github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/|github\.head_ref)"
)
PIPE_TO_SHELL_RE = re.compile(
    r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(sh|bash|zsh|ash|dash)\b",
    re.IGNORECASE,
)
CHECKSUM_HINT_RE = re.compile(r"\b(sha256sum|sha512sum|shasum|gpg\s+--verify)\b", re.IGNORECASE)
SECRET_REF_RE = re.compile(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)")
DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+[Aa][Ss]\s+([^\s]+))?",
    re.IGNORECASE,
)
DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

# Common rule metadata used by SARIF export.
RULE_DOCS = {
    "CM-001": ("Pwn request: pull_request_target checks out untrusted PR code", "CWE-829"),
    "CM-002": ("Shell expression injection in run block", "CWE-78"),
    "CM-003": ("Mutable action ref in privileged job", "CWE-1357"),
    "CM-004": ("Mutable action ref in read-only job", "CWE-1357"),
    "CM-005": ("Reusable workflow called on mutable ref", "CWE-1357"),
    "CM-006": ("secrets: inherit passed to reusable workflow", "CWE-269"),
    "CM-007": ("Missing or write-all workflow permissions", "CWE-250"),
    "CM-008": ("Write permissions granted at workflow scope", "CWE-250"),
    "CM-009": ("Unverified remote script piped to shell", "CWE-829"),
    "CM-010": ("Floating Dockerfile base image without digest", "CWE-1357"),
    "CM-011": ("Publish/OIDC job lacks environment protection gate", "CWE-284"),
    "CM-012": ("Missing repository governance controls", None),
    "CM-013": ("Checkout persists credentials in privileged/PR job", "CWE-522"),
}


def is_pinned_ref(ref: str) -> bool:
    """Return True if a GitHub Action or reusable workflow ref is a 40-char SHA."""
    return bool(SHA40_RE.match(ref))


def split_uses(uses: str) -> tuple:
    """Split `owner/repo[/path]@ref` into `(target, ref)`. Local `./` paths return `(uses, "")`."""
    uses = uses.strip()
    if uses.startswith("./"):
        return uses, ""
    if "@" not in uses:
        return uses, ""
    target, ref = uses.rsplit("@", 1)
    return target, ref


def extract_secret_refs(text: str) -> List[str]:
    """Return unique secret names referenced as `secrets.NAME`."""
    return sorted({m.group(1) for m in SECRET_REF_RE.finditer(text)})


def job_write_scopes(wf: WorkflowSummary, job: JobSummary) -> List[str]:
    """Effective write scopes held by a job."""
    effective = wf.permissions if job.permissions_inherited else job.permissions
    writes: List[str] = []
    for scope, access in effective.items():
        if access == "write-all":
            writes.append("write-all")
        elif access == "write" and scope in SENSITIVE_WRITE_SCOPES:
            writes.append(f"{scope}: write")
    if not effective and wf.permissions_mode == "write-all":
        writes.append("write-all")
    return sorted(set(writes))


def evaluate_workflow(wf: WorkflowSummary) -> List[Finding]:
    """Run all workflow- and job-level authority rules."""
    findings: List[Finding] = []
    trigger_label = ", ".join(wf.triggers) if wf.triggers else "unknown"
    has_pr_target = "pull_request_target" in wf.triggers
    has_pr = "pull_request" in wf.triggers or has_pr_target
    has_release_trigger = any(t in RELEASE_TRIGGERS for t in wf.triggers)

    # CM-007: Missing or write-all permissions block at workflow level
    if wf.permissions_mode == "write-all":
        findings.append(
            Finding(
                rule_id="CM-007",
                severity=HIGH,
                confidence="high",
                detection="structural",
                title="Workflow grants `permissions: write-all`",
                detail="Every job without an explicit override inherits full write access across the repository.",
                fix="Replace `write-all` with `permissions: contents: read` at the workflow level and grant write scopes only to the specific job that needs them.",
                path=wf.path,
                line=wf.permissions_line,
                chain=[trigger_label, wf.path, "permissions: write-all"],
                cwe="CWE-250",
            )
        )
    elif wf.permissions_mode == "unspecified":
        any_job_explicit = any(not j.permissions_inherited for j in wf.jobs)
        if not any_job_explicit or len(wf.jobs) > 1:
            findings.append(
                Finding(
                    rule_id="CM-007",
                    severity=MEDIUM,
                    confidence="high",
                    detection="structural",
                    title="Workflow omits top-level `permissions:` block",
                    detail="Without an explicit `permissions:` block, GITHUB_TOKEN inherits the repository or organization default, which may include broad write access.",
                    fix="Add `permissions: { contents: read }` (or YAML block form) at the top level and grant write scopes per job.",
                    path=wf.path,
                    line=1,
                    chain=[trigger_label, wf.path, "default GITHUB_TOKEN"],
                    cwe="CWE-250",
                )
            )

    # CM-008: Workflow-level write permissions shared across multiple jobs
    wf_writes = sorted(
        f"{k}: write" for k, v in wf.permissions.items() if v == "write" and k in SENSITIVE_WRITE_SCOPES
    )
    if wf_writes and len(wf.jobs) > 1:
        findings.append(
            Finding(
                rule_id="CM-008",
                severity=MEDIUM,
                confidence="high",
                detection="structural",
                title="Write permissions granted at workflow scope across multiple jobs",
                detail=f"Scopes ({', '.join(wf_writes)}) apply to all {len(wf.jobs)} jobs in this workflow unless overridden.",
                fix="Set `permissions: contents: read` at the top level and move write scopes down to the single job that requires them.",
                path=wf.path,
                line=wf.permissions_line,
                chain=[trigger_label, wf.path, ", ".join(wf_writes)],
                cwe="CWE-250",
            )
        )

    for job in wf.jobs:
        writes = job_write_scopes(wf, job)
        is_privileged = bool(writes) or bool(job.secrets)
        priv_summary = ", ".join(writes + ([f"secrets({len(job.secrets)})"] if job.secrets else []))

        # CM-001: pull_request_target + untrusted PR head checkout
        if has_pr_target:
            for act in job.actions:
                target, _ = split_uses(act["uses"])
                ref_input = str(act.get("with", {}).get("ref", ""))
                if target.endswith("actions/checkout") and UNTRUSTED_REF_RE.search(ref_input):
                    chain = ["pull_request_target", f"job:{job.job_id}"]
                    if priv_summary:
                        chain.append(priv_summary)
                    chain.append(f"checkout ref={ref_input}")
                    findings.append(
                        Finding(
                            rule_id="CM-001",
                            severity=CRITICAL,
                            confidence="high",
                            detection="structural",
                            title="Pwn request: `pull_request_target` checks out untrusted PR head",
                            detail=f"Job `{job.job_id}` runs in the base repository context on `pull_request_target` and checks out `{ref_input}`, giving fork code access to secrets and write tokens.",
                            fix="Switch the trigger to `pull_request`, or split into an unprivileged build workflow and a privileged `workflow_run` step that never executes untrusted code.",
                            path=wf.path,
                            line=act["line"],
                            chain=chain,
                            cwe="CWE-829",
                        )
                    )

        # CM-002: Expression injection in `run:` blocks
        for run_step in job.runs:
            cmd = run_step["run"]
            for match in UNTRUSTED_EXPR_RE.finditer(cmd):
                expr = match.group(1)
                sev = CRITICAL if is_privileged else HIGH
                chain = [trigger_label, f"job:{job.job_id}"]
                if priv_summary:
                    chain.append(priv_summary)
                chain.append(f"run:${{{{ {expr} }}}}")
                findings.append(
                    Finding(
                        rule_id="CM-002",
                        severity=sev,
                        confidence="high",
                        detection="structural",
                        title=f"Shell expression injection via `${{{{ {expr} }}}}`",
                        detail=f"Attacker-controlled metadata `{expr}` is interpolated directly into a shell script in job `{job.job_id}`"
                        + (f" holding {priv_summary}." if priv_summary else "."),
                        fix="Pass the expression through a step `env:` variable (e.g. `env: TITLE: ${{ ... }}`) and reference it as a double-quoted shell variable (`\"$TITLE\"`).",
                        path=wf.path,
                        line=run_step["line"],
                        chain=chain,
                        cwe="CWE-78",
                    )
                )
                break  # One finding per run block is clearer than spamming duplicates.

            # CM-009: Remote script piped to shell without checksum check
            if PIPE_TO_SHELL_RE.search(cmd) and not CHECKSUM_HINT_RE.search(cmd):
                chain = [trigger_label, f"job:{job.job_id}"]
                if priv_summary:
                    chain.append(priv_summary)
                chain.append("curl/wget | sh (unverified)")
                findings.append(
                    Finding(
                        rule_id="CM-009",
                        severity=HIGH if is_privileged else MEDIUM,
                        confidence="medium",
                        detection="heuristic",
                        title="Unverified remote script piped directly to shell",
                        detail=f"Job `{job.job_id}` executes a downloaded script via pipe-to-shell without a visible checksum or signature check.",
                        fix="Download to a file first, verify its SHA-256 digest (`sha256sum -c -`) or GPG signature against a pinned value, then execute it.",
                        path=wf.path,
                        line=run_step["line"],
                        chain=chain,
                        cwe="CWE-829",
                    )
                )

        # CM-003 / CM-004: Third-party actions on mutable refs
        for act in job.actions:
            uses = act["uses"]
            target, ref = split_uses(uses)
            if target.startswith("./"):
                continue
            if not ref or not is_pinned_ref(ref):
                ref_label = ref or "<missing ref>"
                if is_privileged:
                    chain = [trigger_label, f"job:{job.job_id}", priv_summary, f"{target}@{ref_label} (mutable)"]
                    findings.append(
                        Finding(
                            rule_id="CM-003",
                            severity=HIGH if "id-token: write" not in writes and "write-all" not in writes else CRITICAL,
                            confidence="high",
                            detection="structural",
                            title=f"Mutable action `{target}@{ref_label}` executes in privileged job",
                            detail=f"Job `{job.job_id}` holds {priv_summary}. If the `{ref_label}` tag or branch is retargeted upstream, malicious code immediately inherits those capabilities.",
                            fix=f"Pin `{target}` to a full 40-character commit SHA (`{target}@<commit-sha> # {ref_label}`).",
                            path=wf.path,
                            line=act["line"],
                            chain=chain,
                            cwe="CWE-1357",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            rule_id="CM-004",
                            severity=MEDIUM,
                            confidence="high",
                            detection="structural",
                            title=f"Mutable action `{target}@{ref_label}` in read-only job",
                            detail=f"Action `{target}` tracks mutable ref `{ref_label}`. Blast radius is reduced because job `{job.job_id}` holds no detected write scopes or secrets, though code still runs in CI.",
                            fix=f"Pin `{target}` to a full 40-character commit SHA (`{target}@<commit-sha> # {ref_label}`).",
                            path=wf.path,
                            line=act["line"],
                            chain=[trigger_label, f"job:{job.job_id}", f"{target}@{ref_label} (mutable)"],
                            cwe="CWE-1357",
                        )
                    )

            # CM-013: actions/checkout persists GITHUB_TOKEN by default
            if target.endswith("actions/checkout") and (is_privileged or has_pr):
                persist = act.get("with", {}).get("persist-credentials")
                if persist is not False and str(persist).lower() != "false":
                    findings.append(
                        Finding(
                            rule_id="CM-013",
                            severity=MEDIUM if is_privileged else LOW,
                            confidence="high",
                            detection="structural",
                            title="`actions/checkout` persists token in `.git/config`",
                            detail=f"Job `{job.job_id}` uses `actions/checkout` without `persist-credentials: false`, leaving GITHUB_TOKEN readable on disk for every subsequent step and tool.",
                            fix="Add `with: { persist-credentials: false }` unless a later step explicitly pushes with the checked-out git config.",
                            path=wf.path,
                            line=act["line"],
                            chain=[trigger_label, f"job:{job.job_id}", "checkout (persist-credentials: true)"],
                            cwe="CWE-522",
                        )
                    )

        # CM-005 / CM-006: Reusable workflow calls
        for call in job.reusable_calls:
            uses = call["uses"]
            target, ref = split_uses(uses)
            inherits_secrets = bool(call.get("secrets_inherit"))
            if inherits_secrets:
                findings.append(
                    Finding(
                        rule_id="CM-006",
                        severity=HIGH,
                        confidence="high",
                        detection="structural",
                        title=f"`secrets: inherit` forwarded to `{target}`",
                        detail=f"Job `{job.job_id}` forwards every repository/environment secret available to the caller into `{uses}`.",
                        fix="Pass only the specific named secrets the reusable workflow actually requires.",
                        path=wf.path,
                        line=call["line"],
                        chain=[trigger_label, f"job:{job.job_id}", "secrets: inherit", uses],
                        cwe="CWE-269",
                    )
                )
            if not target.startswith("./") and (not ref or not is_pinned_ref(ref)):
                ref_label = ref or "<missing ref>"
                findings.append(
                    Finding(
                        rule_id="CM-005",
                        severity=CRITICAL if inherits_secrets else HIGH,
                        confidence="high",
                        detection="structural",
                        title=f"Reusable workflow `{target}@{ref_label}` tracks mutable ref",
                        detail=f"Calling a remote reusable workflow by mutable tag/branch `{ref_label}` delegates execution"
                        + (" and all inherited secrets." if inherits_secrets else "."),
                        fix=f"Pin `{target}` to a full 40-character commit SHA.",
                        path=wf.path,
                        line=call["line"],
                        chain=[trigger_label, f"job:{job.job_id}", f"{target}@{ref_label} (mutable)"],
                        cwe="CWE-1357",
                    )
                )

        # CM-011: OIDC / publish job lacks GitHub environment protection gate
        if has_release_trigger and not job.environment:
            has_oidc = "id-token: write" in writes
            has_publish_secret = any(
                any(tok in s.upper() for tok in ("PYPI", "NPM", "TOKEN", "DEPLOY", "PUBLISH", "AZURE", "AWS"))
                for s in job.secrets
            )
            if has_oidc or (has_publish_secret and "packages: write" in writes):
                findings.append(
                    Finding(
                        rule_id="CM-011",
                        severity=MEDIUM,
                        confidence="medium",
                        detection="structural",
                        title=f"Publish/OIDC job `{job.job_id}` lacks an `environment:` gate",
                        detail=f"Job `{job.job_id}` can mint OIDC tokens or publish packages on `{trigger_label}` without binding to a protected GitHub Environment (required reviewers / branch rules).",
                        fix="Attach a protected GitHub Environment (`environment: pypi` or `environment: release`) configured with branch restrictions or required reviewers.",
                        path=wf.path,
                        line=job.line,
                        chain=[trigger_label, f"job:{job.job_id}", priv_summary or "OIDC/publish", "no environment gate"],
                        cwe="CWE-284",
                    )
                )

    return findings


def evaluate_dockerfile(rel_path: str, text: str) -> tuple:
    """Return `(images, findings)` for a Dockerfile."""
    images: List[dict] = []
    findings: List[Finding] = []
    stages: Set[str] = set()

    for line_no, raw in enumerate(text.splitlines(), start=1):
        match = DOCKER_FROM_RE.match(raw)
        if not match:
            continue
        image = match.group(1)
        alias = match.group(2)
        if alias:
            stages.add(alias.lower())
        if image.lower() == "scratch" or image.lower() in stages:
            continue
        pinned = bool(DIGEST_RE.search(image))
        images.append({"image": image, "line": line_no, "pinned": pinned})
        if not pinned and "$" not in image:
            findings.append(
                Finding(
                    rule_id="CM-010",
                    severity=MEDIUM,
                    confidence="high",
                    detection="structural",
                    title=f"Dockerfile base image `{image}` is not pinned by digest",
                    detail=f"Tag `{image}` is mutable and can silently change upstream between builds.",
                    fix=f"Pin the image by SHA-256 digest (`{image}@sha256:<digest>`).",
                    path=rel_path,
                    line=line_no,
                    chain=[rel_path, f"FROM {image} (mutable)"],
                    cwe="CWE-1357",
                )
            )
    return images, findings


def evaluate_governance(has_codeowners: bool, has_dependabot_actions: bool, has_workflows: bool) -> List[Finding]:
    """Emit low/info governance observations when CI exists without CODEOWNERS or Dependabot."""
    findings: List[Finding] = []
    if not has_workflows:
        return findings
    if not has_codeowners:
        findings.append(
            Finding(
                rule_id="CM-012",
                severity=LOW,
                confidence="high",
                detection="structural",
                title="No `CODEOWNERS` file covering workflows or source",
                detail="Without `CODEOWNERS`, any collaborator with write access may be able to modify `.github/workflows/` without explicit owner review (depending on branch protection).",
                fix="Add `.github/CODEOWNERS` (and require code-owner review on `.github/workflows/` in branch protection).",
                path=".github/CODEOWNERS",
                line=1,
                chain=["repo", ".github/workflows/", "no CODEOWNERS"],
            )
        )
    if not has_dependabot_actions:
        findings.append(
            Finding(
                rule_id="CM-012",
                severity=INFO,
                confidence="high",
                detection="structural",
                title="Dependabot is not configured for `github-actions`",
                detail="Pinned SHA references stay safe but will drift stale without automated update PRs.",
                fix="Add `.github/dependabot.yml` with `package-ecosystem: github-actions` to keep SHA-pinned Actions updated.",
                path=".github/dependabot.yml",
                line=1,
                chain=["repo", ".github/workflows/", "no dependabot (actions)"],
            )
        )
    return findings
