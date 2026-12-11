# Accepted security findings

This is the authoritative register of static-analysis findings that have been
**reviewed and accepted** — either as false positives or as deliberate,
low-risk design choices. Each entry explains *why* the finding is not being
fixed now and what (if anything) would make us revisit it.

The suppressions in the code (`# nosec`, `# nosemgrep`) silence a finding but
don't explain it. This register is the explanation, so a future reader or
auditor doesn't have to re-litigate a decision that was already made.

## How this works

- **Suppression lives at the call site.** Bandit findings use `# nosec <ID>`;
  Semgrep findings use `# nosemgrep` (bare `# nosemgrep` precedes `# nosec <ID>`
  on the same line so both tools parse cleanly).
- **Scope is narrow.** Only the specific lines below are suppressed. Any *new*
  finding elsewhere still blocks (Bandit) or surfaces (Semgrep log).
- **Each entry is mirrored by a GitHub issue** labeled `accepted-risk`.
- **Reviewed every release.**

## Tooling

| Tool | Role | Blocks? |
|------|------|---------|
| Bandit | SAST of our Python (`security.yml` → `sast`) | **Yes** — medium+ |
| Semgrep (`p/python`, `p/flask`, `p/secrets`) | SAST, advisory (`sast` log) | No |
| pip-audit | Dependency CVEs (`security.yml`) | **Yes** |
| Trivy | Fixable HIGH/CRITICAL in deps + image | **Yes** |
| Claude AI review | PR-only advisory (`security-review.yml`) | No |

## Register

### SEC-ACCEPT-001 — Dev server binds 0.0.0.0
- **Tool / rule:** Bandit `B104`; Semgrep `avoid_app_run_with_bad_host`
- **Location:** `app/app.py:2830` — `app.run(host="0.0.0.0")` inside
  `if __name__ == "__main__"`
- **Classification:** Accepted (by design)
- **Rationale:** runs only when the module is executed directly for local
  development. Production serves via **gunicorn** (see Dockerfile/entrypoint),
  so this bind never applies in production.
- **Optional hardening:** bind `127.0.0.1` for local dev.
- **Revisit trigger:** the `__main__` entrypoint is ever used to serve traffic
  externally.
- **Issue:** #62
