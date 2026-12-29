# DevSecOps Assistant

A read-only **MCP server** that lets an AI assistant read security scan results (Trivy, gitleaks, Semgrep, Checkov) and explain them in plain language to junior and senior engineers. The same engine is also a **pipeline check** (`check`) and a **reusable GitHub Action** that pass or fail a build. It never runs scanners and never changes anything. Trusted code decides priorities. The AI only explains.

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
| Trivy | Vulnerabilities in dependencies, and Misconfigurations in Dockerfiles and Terraform | Built |
| gitleaks | Secrets in code and history | Built |
| Semgrep | Code issues, read from SARIF | Built |
| Checkov | Misconfigurations in Terraform, Kubernetes and Dockerfiles, read from SARIF | Built |
| CodeQL and other SARIF scanners | Code issues and more | Planned |

Trivy and gitleaks reports are `.json` files. Semgrep and Checkov reports are `.sarif` files (`semgrep --sarif`, `checkov -o sarif`). A new SARIF scanner needs one entry in the scanner list and a real sample report, not a new parser. See [docs/adr/0014-read-sarif-reports.md](docs/adr/0014-read-sarif-reports.md).

## Use it in a pipeline

The same engine that powers the MCP tools can gate a build. Your pipeline runs the scanners and saves their JSON reports in a folder. Then:

```bash
uv run devsecops-assistant check sample_reports
```

```text
RESULT: FAIL
Policy: fail when any finding is HIGH or above, and when any secret is found.
Reports checked: 6. Blocking findings: 21.
```

The `sample_reports` folder holds fake reports with findings on purpose, so this fails. Put `.json` and `.sarif` reports in the same folder. Write the check's own `--sarif` output outside the reports folder, because the check refuses to read its own output as a scanner report. In real use the build stops, and the engineer reads the plain-language list that follows.

| Exit code | Meaning |
|---|---|
| `0` | Pass: nothing at or above the limit, and no secret |
| `1` | Fail: at least one blocking finding |
| `2` | Error: a report is missing, unknown or damaged. An error is never a pass |

Options:

- `--fail-on {low,medium,high,critical}` sets the severity that fails the build (default `high`). A secret always fails unless you pass `--allow-secrets`.
- `--require trivy,gitleaks` makes a missing scanner an error, so a pipeline cannot pass by quietly skipping one.
- `--waivers FILE` accepts known findings for a limited time, and `--strict-suppressions` counts findings suppressed in code (`nosemgrep`, `checkov:skip`) again. Accepted findings never fail the build, but they are always listed with who accepted them and until when. Secrets can never be waived. See [docs/waivers.md](docs/waivers.md).
- `--summary FILE` writes a Markdown summary, `--json FILE` writes the full result, and `--sarif FILE` writes a SARIF 2.1.0 file for GitHub's Security tab. No file is written when the check ends in an error.

### As a GitHub Action

The repository is also a composite Action. Pin it to a full commit hash, because a tag or branch can be moved by someone else:

```yaml
- uses: OWNER/REPO@<full-commit-sha>
  with:
    reports: ${{ runner.temp }}/reports
    require: trivy,gitleaks
    fail-on: high
```

It needs no secrets and no token, and it does not install or run scanners. All inputs are in [docs/github-action.md](docs/github-action.md). This repository's own `review` job uses it, and writes a summary like this on every run:

![The review job summary on a GitHub Actions run: Security check PASS, two reports checked, no blocking findings](docs/images/review-summary.png)

Uploading the SARIF file to GitHub's code scanning needs a public repository (or an organisation with GitHub Code Security), so that step waits until this project goes public.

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
├── analysis.py      reads a folder of reports and merges findings
├── rollup.py        groups findings into short summaries
├── check.py         the pipeline check, exit codes and SARIF
├── waivers.py       the waiver file: accepted findings that expire
├── scanners/        one reader per format (Trivy, gitleaks, SARIF)
└── tools/           MCP tools
tests/               automated tests
sample_reports/      fake reports for trying it out
docs/                design decisions, guides and images
scripts/             helper scripts and the local git hook
action.yml           the reusable GitHub Action
```

## Roadmap

Done: Trivy and gitleaks readers (including Trivy misconfigurations), a SARIF reader (Semgrep and Checkov), common finding shape, scanner registry, guided and summary output, merged duplicate findings, upgrade suggestions, audit log, pipeline `check` with exit codes, SARIF output, accepted findings (waivers with an expiry, and visible suppressions in code), a reusable GitHub Action, CI for this repo (tests, lint, secret scan, dependency scan, pinned actions), tests.

Next:
- [ ] A tool that reviews a GitHub Actions workflow and reports gaps in the same finding format
- [ ] A baseline generator that writes waivers for a project's existing findings, so only new ones block
- [ ] More SARIF scanners, starting with CodeQL, each added with a real sample report
- [ ] Exploit-likelihood ranking (EPSS and CISA KEV)
- [ ] Upload SARIF to GitHub's Security tab, once the repository is public
- [ ] Authentication and per-tool permissions
- [ ] Docker tools and live cloud alerts
- [ ] Secure pipeline and infrastructure design, delivered as pull requests for human review, never applied by the assistant
- [ ] Local model option so company data stays private

## Limitations

- Reads reports only. It does not run scanners, in the server or in the Action.
- Priority is based on severity and fix availability, not yet on real-world exploitation.
- Version comparison handles plain dotted versions. Anything else is marked for manual check.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [decision 0016](docs/adr/0016-apache-2-licence.md). Copyright 2026 Nwaeke Frank.

To report a security problem, see [SECURITY.md](SECURITY.md).

## Author

Nwaeke Frank ([@frankberlintech](https://github.com/frankberlintech))

## Design decisions

Why it is built this way, one short note per decision: [docs/adr/README.md](docs/adr/README.md).

## Secure pipeline guide

Ideas for making any CI/CD pipeline safer, with where each one appears in this project's own pipeline: [docs/secure-pipeline.md](docs/secure-pipeline.md).
