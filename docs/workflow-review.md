# Review your GitHub Actions workflows

A workflow file is code that runs with your repository's secrets. A weak one can let an outsider steal them. [zizmor](https://docs.zizmor.sh/) is an open source scanner that audits these files. This tool does not review workflows itself. It reads zizmor's report, ranks the findings, explains them in plain language and passes or fails the build (decision [0018](adr/0018-read-zizmor-reports.md)).

## 1. Run zizmor and save the report

```bash
zizmor --offline --format sarif . > reports/zizmor.sarif
```

- `--offline` needs no GitHub token and makes no network call. Four audits that need the network are skipped (`impostor-commit`, `ref-confusion`, `known-vulnerable-actions`, `stale-action-refs`).
- Save the report in the folder your other scanner reports are in, and **outside** the folder zizmor scans.
- zizmor reads `.github/workflows/`, `action.yml` files and Dependabot settings under the folder you give it.

## 2. Read it with this tool

```bash
devsecops-assistant check reports --require zizmor
```

`--require zizmor` makes a missing report an error, so a pipeline cannot pass by forgetting to run the scanner.

**Do not rely on zizmor's own exit code.** With `--format sarif`, zizmor ends with exit code 0 even when it found problems. The pass or fail comes from `check`, which reads the report. zizmor's exit code 1 does mean it failed to run, and that step should fail the build too.

## What the findings look like

Each rule id starts with `zizmor/`, for example `zizmor/unpinned-uses`. The severity is zizmor's own rating: informational and low count as LOW, then MEDIUM and HIGH. The advice for the ten most common rules is written and reviewed in this project. Other rules get general advice and a link to [zizmor's list of rules](https://docs.zizmor.sh/audits/).

## Accept a known finding

Use a waiver with the rule id and the workflow file (see [waivers](waivers.md)):

```toml
[[waiver]]
scanner = "zizmor"
id      = "zizmor/unpinned-uses"
path    = ".github/workflows/ci.yml"
reason  = "Demo only: this action is pinned by our own mirror until the next release."
owner   = "your-name"
created = 2026-12-01
expires = 2027-02-01
```

## In this project's own pipeline

The project reviews its own workflow files this way. The `review` job in `.github/workflows/ci.yml` runs zizmor and saves `zizmor.sarif` next to the Trivy and gitleaks reports. Our Action then reads all three with `require: trivy,gitleaks,zizmor` and `fail-on: high`.

- zizmor is a locked development dependency (`pyproject.toml` and `uv.lock`), so its version and file hashes are fixed. After you update the project, run `uv sync` to install it.
- It runs offline and gets no token or secret.
- A test (`tests/test_zizmor_pipeline.py`) runs the real zizmor on the real workflow files and checks that they pass this review.
- zizmor runs in its default mode here. See the next section for what that mode leaves out.

## What zizmor's default mode does not show

In its default mode, zizmor does not report a top-level `permissions: write-all`. The same mistake at job level is reported as HIGH. To include the top-level case, add `--persona pedantic` to the command. That mode also adds style notes, such as a workflow or a job without a name. They are rated Informational or Low, so with `fail-on: high` they never fail the build, but they do appear in the list of findings. On this project's own workflows the stricter mode reports nine notes in all, none above Low.

## A known limit: inline ignores are invisible

If a workflow line carries a `# zizmor: ignore[rule]` comment, zizmor leaves that finding out of its report. This tool cannot list it as "suppressed in code" or count it again with `--strict-suppressions`. If you want every accepted finding shown with an owner and an expiry date, use a waiver and not an inline ignore.

## Where it fits in a pipeline

zizmor only reads files, so it runs in the first stage next to the other source scanners (gitleaks, Semgrep, Checkov, Trivy). The review job that runs `check` comes after, once all the reports are saved.
