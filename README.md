# chainmap

**Map the transitive authority graph behind your CI/CD & release pipeline — who (and what unpinned action, reusable workflow, or expression) can rewrite your code, read your secrets, or ship a release.**

Flat CI linters check individual lines (*"is `actions/checkout` pinned?"*) and stop there. That misses the real blast radius:

- A **mutable action** (`@v4` or `@main`) in a **read-only lint job** is a medium risk. The exact same mutable action inside a job holding **`id-token: write`** or **`secrets.PYPI_API_TOKEN`** is a direct path to your release artifact.
- A **`pull_request_target`** trigger that checks out `github.event.pull_request.head.sha` hands base-repo secrets and write tokens to untrusted fork code (**pwn request**).
- A **reusable workflow** on a mutable tag combined with **`secrets: inherit`** delegates every available secret to code you do not pin.

`chainmap` parses `.github/workflows/*.yml`, `Dockerfile*`, `CODEOWNERS`, and `.github/dependabot.yml` using the **Python standard library alone** — no runtime dependencies, no network calls, no API keys required.

> **Capability map, not an accusation.** A high score measures *unmitigated holder privilege and mutable trust edges*, not intent.

---

## Try it in one command

Requires Python 3.9+.

```bash
python3 -m chainmap scan examples/vulnerable-ci
```

Or install locally:

```bash
pip install -e .
chainmap scan /path/to/repo
chainmap graph /path/to/repo
chainmap scan . --format sarif -o chainmap.sarif
chainmap scan . --format html -o report.html
chainmap scan . --format json
chainmap scan . --fail-on high
```

### Example output

```text
chainmap 0.1.0 · vulnerable-ci
  1 workflow(s) · 1 Dockerfile(s) · 13 graph nodes · 11 edges

  CRITICAL  blast-radius score 100/100  (crit 5 · high 2 · med 4 · low 1 · info 1)

  critical  CM-001 · structural/high  Pwn request: `pull_request_target` checks out untrusted PR head
            .github/workflows/release.yml:16
            path: pull_request_target → job:build → contents: write, id-token: write, secrets(1) → checkout ref=${{ github.event.pull_request.head.sha }}

  critical  CM-003 · structural/high  Mutable action `third-party/publisher@main` executes in privileged job
            .github/workflows/release.yml:26
            path: pull_request_target, release → job:build → contents: write, id-token: write, secrets(1) → third-party/publisher@main (mutable)

authority graph
  trigger: pull_request_target
  └── triggers → release-on-pr
      ├── defines → build
      │   ├── grants → contents: write
      │   ├── grants → id-token: write
      │   ├── reads → secrets.PYPI_API_TOKEN
      │   ├── executes → actions/checkout@v4  [mutable, PRIVILEGED]
      │   └── executes → third-party/publisher@main  [mutable, PRIVILEGED]
      └── defines → notify
          └── calls → some-org/shared-ci/.github/workflows/notify.yml@main  [mutable, PRIVILEGED, secrets: inherit]
```

---

## What it checks

| Rule | Severity | What it detects |
| --- | --- | --- |
| `CM-001` | critical | `pull_request_target` checking out untrusted PR head (`head.sha` / `head.ref` / `refs/pull/`) |
| `CM-002` | critical / high | Untrusted `${{ github.event.* }}` or `github.head_ref` interpolated into a `run:` shell block (escalated when job holds write perms or secrets) |
| `CM-003` | critical / high | Action on mutable ref (`@main`, `@v4`, missing ref) inside a job holding write permissions or secrets |
| `CM-004` | medium | Action on mutable ref inside a read-only job |
| `CM-005` | critical / high | Remote reusable workflow on mutable ref (critical with `secrets: inherit`) |
| `CM-006` | high | `secrets: inherit` forwarded to a reusable workflow |
| `CM-007` | high / medium | `permissions: write-all` or omitted top-level `permissions:` block |
| `CM-008` | medium | Sensitive write scopes granted at workflow level across multiple jobs |
| `CM-009` | high / medium | Unverified `curl`/`wget ... | sh` without visible `sha256sum`/`sha512sum`/`gpg --verify` (heuristic) |
| `CM-010` | medium | Floating `Dockerfile` `FROM` image without `@sha256:` digest (skips `scratch` and stage aliases) |
| `CM-011` | medium | Release/OIDC/publish job without a protected GitHub `environment:` gate |
| `CM-012` | low / info | Missing `CODEOWNERS` or Dependabot `github-actions` config |
| `CM-013` | medium / low | `actions/checkout` without `persist-credentials: false` in privileged or PR jobs |

Every finding labels both its **detection method** (`structural` vs `heuristic`) and **confidence** (`high` vs `medium`).

---

## Outputs

- **`text`** (default) — terminal summary, blast-radius score, transitive `path:` chains, and Unicode authority graph
- **`json`** — full graph (`nodes`, `edges`), findings, counts, and warnings
- **`sarif`** — SARIF 2.1.0 ready for GitHub Code Scanning
- **`html`** — self-contained report with a strict CSP (`default-src 'none'; style-src 'unsafe-inline'`) and zero external assets or scripts

## Running tests

```bash
python3 -m unittest discover -s tests -v
python3 -m chainmap scan . --fail-on low
```

## Limitations (alpha)

- Uses a focused, zero-dependency, line-tracking YAML subset parser tuned for GitHub Actions. Exotic YAML features (anchors/aliases) emit explicit warnings instead of silently misparsing.
- Does not fetch remote action source code or query live GitHub branch protection / org settings.
- Expression injection detection focuses on direct `${{ ... }}` interpolation inside `run:` blocks; indirect taint across multi-step env/output chains is planned.

## License

MIT
