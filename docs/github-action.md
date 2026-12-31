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

This example uses two scanners to stay short. For all five, copy the complete job from [`examples/review-job.yml`](examples/review-job.yml). It is audited by zizmor in this project's tests, like any workflow we ship.

## The scanners and how to run each one

Run the scanners in your own steps, save every report in one folder, then let the Action read the folder. These are the commands, checked against the real tools. `reports/` stands for your report folder.

| `require:` name | Report file | What it checks | Command |
|---|---|---|---|
| `trivy` | `.json` | Vulnerable libraries | `trivy fs --scanners vuln --ignore-unfixed --format json --output reports/trivy.json .` |
| `gitleaks` | `.json` | Secrets in the whole git history | `gitleaks git --redact --exit-code 0 --report-format json --report-path reports/gitleaks.json .` |
| `semgrep` | `.sarif` | Flaws in your own code | `semgrep scan --config p/default --sarif --output reports/semgrep.sarif --metrics off .` |
| `checkov` | `.sarif` | Terraform, Kubernetes and Dockerfile misconfigurations | `checkov -d . -o sarif --output-file-path reports --soft-fail` |
| `zizmor` | `.sarif` | GitHub Actions workflow files | `zizmor --offline --format sarif . > reports/zizmor.sarif` |

Checkov names its report `results_sarif.sarif` inside the folder you give it. That is fine, because the Action reads every `.json` and `.sarif` file in the folder and finds out which scanner made it from the content.

**A scanner must not decide the result.** Every command above is written so its step succeeds even when it finds problems: `--exit-code 0`, `--soft-fail`, or because the tool exits 0 when it writes SARIF. Then one step applies one policy to all the reports: `check` decides. If you let each scanner's exit code decide, you get five different rules, and a scanner that crashes can look like a pass. A scanner that fails to run still fails its own step.

zizmor's default level (`regular`) does not report a top-level `permissions: write-all`. The example job keeps one setting, `ZIZMOR_PERSONA`, in the scan step: change `regular` to `pedantic` to include it. See [workflow review](workflow-review.md).

## Pin the Action to a full commit hash

Always write the full 40-character commit hash after the `@`, never a branch or a tag. A tag or a branch can be moved by someone else, and then your pipeline would run code you never reviewed. A full commit hash cannot be moved. To find it, open the commit on GitHub and copy the whole hash, or run `git rev-parse HEAD` in a clone at the commit you reviewed.

## Questions teams ask

**Which Python do I need?** None in your project. The Action installs uv, and uv provides Python 3.13 for the tool in a separate environment. For the Action, your project's Python version does not matter (a project on Python 3.12 works), and nothing is installed into your project. Python 3.13 and uv are only needed to run the MCP server on your own machine.

**Do I need an account, a token or an AI model?** No. The Action reads files. No token, no account and no model. It does not send your reports anywhere.

**Where do I get the commit hash?** In a clone of this repository at the commit you reviewed, run `git rev-parse HEAD`. It prints the full 40-character hash. Use that, never a tag or a branch name.

**I do not use Terraform, Docker or Kubernetes. Do I need Checkov?** No. To skip any scanner, delete its command from the job and remove its name from `require`. (Checkov in a project with no infrastructure files still writes an empty report, so keeping it does no harm. It only costs time.)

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
