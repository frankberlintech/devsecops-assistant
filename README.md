# DevSecOps Assistant

An MCP server that lets an AI assistant read security scanner results and explain them, with security enforced in code rather than in prompts.

**Status:** early development (Phase 1). Read-only.

## What it does today

| Tool | Purpose |
|---|---|
| `list_reports` | List the scanner reports available to the server |
| `get_vulnerability_report` | Summarize a Trivy vulnerability report: counts by severity plus the top findings, filtered by minimum severity |
| `get_secret_scan_results` | Summarize a gitleaks report: findings by rule, file and line. Secret values are never returned |

Counting, sorting and filtering are done in code, so results are deterministic. A language model only explains them.

## Security design

- **The model proposes, server code decides.** Every argument is validated in code before use.
- **Read-only.** The server cannot change anything. Both tools are marked `readOnlyHint`.
- **No hardcoded secrets.** All configuration comes from environment variables. `.env` is git-ignored; only `.env.example` is committed.
- **Path safety.** Report names are checked against a strict pattern, resolved, and must sit directly inside the reports folder. Path traversal and symlink escapes are rejected. Reports have a size cap.
- **Scanner text is untrusted.** Text from reports is cleaned and length-limited, and responses say it is data, not instructions.
- **Audit log.** Every tool call is written to `logs/audit.jsonl` (tool, arguments, outcome). Secrets are never logged.

## Setup

Requires [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/frankberlintech/devsecops-assistant.git
cd devsecops-assistant
uv sync
cp .env.example .env
uv run pytest -q
```

Create a report with [Trivy](https://trivy.dev/), then point `REPORTS_DIR` in `.env` at the folder holding it:

```bash
mkdir -p reports
trivy fs --scanners vuln --format json --output reports/my-scan.json .
```

Try the server with the MCP Inspector:

```bash
npx @modelcontextprotocol/inspector --cli uv run devsecops-assistant \
  --method tools/call --tool-name get_vulnerability_report \
  --tool-arg report_name=my-scan.json --tool-arg min_severity=MEDIUM
```

## Roadmap

- Suggested upgrade version computed per package
- Terraform misconfiguration findings from Trivy
- CI: tests, gitleaks, Semgrep, Trivy, pip-audit
- Live pipeline and cloud alert tools (needs authentication first)
- Proposing infrastructure changes as pull requests, never applying them directly
