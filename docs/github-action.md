# Use the check in your own GitHub pipeline

This repository ships a reusable GitHub Action. It reads the scan reports your pipeline already saves (Trivy and gitleaks as `.json` files, Semgrep, Checkov and zizmor as `.sarif` files, all in one folder; see [workflow review](workflow-review.md) for zizmor) and passes or fails the build with one clear verdict. It also writes a readable summary on the run page.

The Action does not run the scanners. Your own steps run them and save their reports in a folder. The Action only reads that folder. So it needs no accounts, no tokens and no model.

## Quick start

```yaml
name: Security review
on:
  pull_request:

# Read-only. The Action needs no more than this.
permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      # Your own steps run the scanners and save their JSON reports in one folder.
      - name: Scan and save the reports
        run: |
          mkdir "$RUNNER_TEMP/reports"
          gitleaks git --redact --exit-code 0 \
            --report-format json --report-path "$RUNNER_TEMP/reports/gitleaks.json" .
          trivy fs --scanners vuln --ignore-unfixed --format json \
            --output "$RUNNER_TEMP/reports/trivy.json" .

      - name: Review the results
        uses: frankberlintech/devsecops-assistant@<full-commit-sha>
        with:
          reports: ${{ runner.temp }}/reports
          require: trivy,gitleaks
          fail-on: high
```

Replace `<full-commit-sha>` with the commit you reviewed. Install the scanners at a fixed version and check their checksum, as our own pipeline does (see [the secure pipeline guide](secure-pipeline.md)).

## Pin the Action to a full commit hash

Always write the full 40-character commit hash after the `@`, never a branch or a tag. A tag or a branch can be moved by someone else, and then your pipeline would run code you never reviewed. A full commit hash cannot be moved. To find it, open the commit on GitHub and copy the whole hash, or run `git rev-parse HEAD` in a clone at the commit you reviewed.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `reports` | none, required | The folder that holds the report files (`.json` and `.sarif`). Do not write this Action's own `sarif-file` output into it. |
| `fail-on` | `high` | Fail when a finding is at or above this severity: `low`, `medium`, `high` or `critical`. |
| `require` | empty | Scanners that must have a report, for example `trivy,gitleaks`. A missing report is an error, so a pipeline that stops running a scanner cannot pass. |
| `allow-secrets` | `false` | Set to `true` so a leaked secret does not fail the build. It is still reported. By default any secret fails the build. |
| `summary` | `true` | Add a Markdown summary to the job summary page. |
| `waivers-file` | empty | A TOML file of findings your team accepted for a limited time. They do not fail the build, but each is listed with its reason, owner and expiry. See [waivers](waivers.md). |
| `strict-suppressions` | `false` | Set to `true` so findings suppressed in code (`nosemgrep`, `checkov:skip`) count like any other. By default they do not fail the build, but they are listed. |
| `sarif-file` | empty | Write every finding to this file as SARIF 2.1.0. Nothing is written when the check errors. |
| `json-file` | empty | Write the result to this file as JSON. |

`allow-secrets`, `summary` and `strict-suppressions` accept exactly `true` or `false`. Any other value is an error.

## The result and the exit codes

The step ends with one of three exit codes:

- **0** means nothing at or above `fail-on`, and no leaked secret unless you allowed it.
- **1** means findings at or above `fail-on`, or a leaked secret. The build fails.
- **2** means something could not be trusted: a report was unreadable, unknown, too large or missing, a required scanner had no report, an input was invalid, or an output file could not be written. The build fails too. An error is never a pass.

## Show the findings in GitHub's Security tab

Set `sarif-file` and then upload the file with GitHub's own upload action. This needs the permission `security-events: write` for that job. Code scanning is available for public repositories, and for organisation repositories with GitHub Code Security. A private repository on a free personal plan cannot show the results, but the SARIF file can still be written and opened in a viewer.

## What the Action does for safety

- Inputs reach the script only as environment variables, so a value from a workflow can never become shell code.
- A folder name that starts with a dash is treated as a folder name, never as an option.
- It installs its own dependencies from a lock file, into the runner's temporary folder.
- It needs no secrets and no token, and it never prints secret values or the scanner's free text.
