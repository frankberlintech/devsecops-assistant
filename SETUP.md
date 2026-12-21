# DevSecOps assistant: starter setup

A read-only MCP server that summarizes Trivy vulnerability reports.

## Folder layout

```text
devsecops-assistant/
├── pyproject.toml, uv.lock, .python-version   # created by uv
├── .env.example        # committed, no real values
├── .env                # yours, git-ignored
├── SETUP.md
├── sample_reports/     # fake Trivy report for testing
├── logs/               # audit log, git-ignored
├── src/devsecops_assistant/
│   ├── __init__.py     # entry point: main()
│   ├── server.py       # builds the server, registers tool groups
│   ├── config.py       # settings from environment variables only
│   ├── audit.py        # one JSON line per tool call
│   ├── scanners/       # one module per scanner
│   │   ├── common.py   # path safety, text cleaning, severity ranking
│   │   └── trivy.py
│   └── tools/          # one module per tool group
│       └── vulnerabilities.py
└── tests/
```

## Set up (from your home folder)

```bash
deactivate 2>/dev/null
cd ~
uv init --package devsecops-assistant --python 3.13
cd devsecops-assistant
uv add "mcp[cli]==1.30.0" python-dotenv
uv add --dev pytest
unzip -o ~/Downloads/devsecops-assistant-starter.zip
printf '.env\nlogs/\n' >> .gitignore
cp .env.example .env
uv run pytest -q
```

`unzip -o` replaces the placeholder `__init__.py` that uv created. The tests should
report 23 passed.

## Try it

With the MCP Inspector (needs Node.js: `sudo pacman -S nodejs npm`):

```bash
npx @modelcontextprotocol/inspector uv run devsecops-assistant
```

Open the address it prints, connect, and call `list_reports`, then
`get_vulnerability_report` with `trivy-sample.json`.

## Security rules in this code

- No secrets in source. Settings come from environment variables; `.env` is git-ignored.
- Only a plain `*.json` file name inside `REPORTS_DIR` is accepted. Path tricks and symlinks out of the folder are rejected.
- Arguments are validated (allowed severities, a hard maximum on `limit`) and report size is capped.
- Ranking and counting happen in code. Scanned text is cleaned, shortened and marked as untrusted data.
- Every call is written to the audit log; if the log cannot be written, the call fails.
- stdio transport: no network port is opened. Add authentication at the server boundary before ever using HTTP.
- Never print to stdout in server code: stdout is the protocol channel.
