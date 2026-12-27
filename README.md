# DevSecOps Assistant

A read-only **MCP server** that lets an AI assistant read security scan results (Trivy, gitleaks) and explain them in plain language to junior and senior engineers. It never runs scanners and never changes anything. Trusted code decides priorities. The AI only explains.

> **Status: early.** Built step by step, test first. What exists is listed below, and so is what does not yet.

## Why

Scanners produce long reports in different formats. Juniors don't know where to start. Seniors don't want to read 300 lines. This tool turns any supported report into one common shape, ranks it, and explains it in words anyone can act on.

## How it works

```mermaid
flowchart LR
    P[CI pipeline] -->|writes report files| R[(reports folder)]
    R --> A[Adapter per scanner]
    A --> F[Common finding shape]
    F --> T[Priority and plain-language wording from reviewed templates]
    T --> M[MCP tools]
    M --> C[AI chat host]
    C --> E[Engineer]
```

Scanners run in your pipeline, not in this server. The server only reads the report files they leave behind.

## Design principles

- **Code decides, the model explains.** Priority (do first, do soon, plan) is computed in code. Advice wording comes from reviewed templates, not from the model.
- **Read-only.** Every tool is annotated read-only. Nothing is written to your systems.
- **No secrets in code.** Settings come from environment variables or a git-ignored `.env`. Detected secret values are never returned.
- **Scanner text is untrusted.** Titles and descriptions from reports are cleaned, length-limited and kept separate from our own wording.
- **Pluggable scanners.** One small adapter per scanner. An administrator turns scanners on or off with `ENABLED_SCANNERS`. This is deliberately not an AI tool.
- **Unknown means error, never clean.** An unrecognised report is refused, not reported as "no findings".
- **Audit log.** Every tool call is written as one JSON line.

## Guardrails

```mermaid
flowchart TD
    I[Tool call] --> V[Validate name, size and path]
    V --> S[Block path traversal and symlinks]
    S --> P[Parse with the matching adapter]
    P --> D{Scanner enabled?}
    D -->|no| X[Refuse]
    D -->|yes| O[Build output]
    O --> G[Final guard: no secret value in output]
    G --> L[Write audit line]
    L --> OUT[Return result]
```

## Tools

| Tool | What it does |
|---|---|
| `list_scanners` | Shows supported scanners and which are enabled |
| `get_findings` | Common-format findings from any enabled scanner, with `summary` (compact) or `guided` (what, why, what to do) output |
| `list_reports` | Lists report files available |
| `get_vulnerability_report` | Trivy-specific summary (older tool) |
| `get_secret_scan_results` | gitleaks-specific summary, secret values redacted (older tool) |

`get_findings` also returns `suggested_upgrades`: for each package, the one version that fixes every fixable finding.

## Supported scanners

| Scanner | Finds | Status |
|---|---|---|
| Trivy | Vulnerabilities in dependencies | Built |
| gitleaks | Secrets in code and history | Built |
| Semgrep, Trivy misconfiguration | Code issues, misconfigurations | Planned |

## Quick start

Requires [uv](https://docs.astral.sh/uv/) and Python 3.13.

```bash
git clone https://github.com/frankberlintech/devsecops-assistant.git
cd devsecops-assistant
uv sync
cp .env.example .env        # then set REPORTS_DIR=./sample_reports
uv run pytest -q
npx @modelcontextprotocol/inspector uv run devsecops-assistant
```

| Setting | Meaning |
|---|---|
| `REPORTS_DIR` | Folder the server may read reports from (required) |
| `ENABLED_SCANNERS` | Optional, for example `trivy,gitleaks`. Unset enables all built-in scanners |
| `AUDIT_LOG_PATH` | Optional, defaults to `logs/audit.jsonl` |

The MCP client passes only a few environment variables to the server. Put settings in `.env`, or pass them with the Inspector's `-e KEY=value`.

## Project layout

```text
src/devsecops_assistant/
├── server.py        builds the server, registers tools
├── config.py        settings from environment only
├── audit.py         audit log
├── registry.py      scanner list and enable/disable
├── findings.py      common finding shape, priority, wording
├── adapters.py      detects which scanner made a report
├── scanners/        one reader per scanner
└── tools/           MCP tools
tests/               automated tests
sample_reports/      fake reports for trying it out
```

## Roadmap

Done: Trivy and gitleaks readers, common finding shape, scanner registry, guided and summary output, upgrade suggestions, audit log, tests.

Next:
- [ ] Clearer output: overview sentence, one action per package, merged duplicate findings
- [ ] Semgrep and Trivy misconfiguration readers
- [ ] Exploit-likelihood ranking (EPSS and CISA KEV)
- [ ] CI for this repo (tests, secret scan, pinned actions)
- [ ] Authentication and per-tool permissions
- [ ] Pipeline and Docker tools, live cloud alerts
- [ ] Secure pipeline and infrastructure design, delivered as pull requests for human review, never applied by the assistant
- [ ] Local model option so company data stays private

## Limitations

- Reads reports only. It does not run scanners.
- Priority is based on severity and fix availability, not yet on real-world exploitation.
- Version comparison handles plain dotted versions. Anything else is marked for manual check.

## Author

Nwaeke Frank ([@frankberlintech](https://github.com/frankberlintech))

## Design decisions

Why the project is built this way is recorded in [docs/adr](docs/adr/README.md).

## Secure pipeline guide

Ideas for making any CI/CD pipeline safer, with where each one appears in this project's own pipeline: [docs/secure-pipeline.md](docs/secure-pipeline.md).
