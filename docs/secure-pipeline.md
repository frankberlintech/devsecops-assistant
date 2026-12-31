# Secure pipeline guide

Ideas for any team that wants a safer CI/CD pipeline. Each control says why it matters, how to do it, and where it appears in this project's own pipeline ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)). The examples use GitHub Actions, but the ideas apply to any CI system.

This project's pipeline has five jobs: job `test` runs the tests, job `lint` checks style and types, job `secrets` scans for committed secrets, job `dependencies` scans for vulnerable libraries, and job `review` reads all the saved scan reports with our own tool.

A guard test (`tests/test_ci_workflow.py`) fails the build if the pipeline loses any of these properties, and another test (`tests/test_pipeline_guide.py`) checks that this guide still matches the real file.

## The controls

### 1. Pin every action to a full commit hash

**Why it matters.** A version tag like `v4` can be moved. In 2025 attackers changed the tags of a popular GitHub Action so that every pipeline using it ran their code. A full commit hash cannot be moved.

**How.** Write `uses: owner/action@<40-character commit hash>` and keep the human-readable version in a comment. Let a dependency bot propose updates.

**In our CI.** Every `uses:` line in `ci.yml` ends with a hash, for example `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1`.

### 2. Download tools at a fixed version and verify their checksum

**Why it matters.** A tool you download and run has full access to your build. If the download is swapped, you run the attacker's code.

**How.** Fix the exact version, store the expected SHA-256 hash in your own repository, download, and fail if the hash differs.

**In our CI.** Jobs `secrets` and `dependencies` set `GITLEAKS_SHA256` and `TRIVY_SHA256`, and run `sha256sum --check --strict` before using the files.

### 3. Give the pipeline read-only permissions by default

**Why it matters.** If a step is compromised, the damage is limited by what the pipeline token may do. Least privilege turns a takeover into a nuisance.

**How.** Set the default token permissions to read-only at the top of the workflow. Let a single job ask for more only when it must, and say why.

**In our CI.** `ci.yml` starts with `permissions:` and `contents: read`, and no job asks for more.

### 4. Do not keep the checkout token

**Why it matters.** By default, checkout stores the repository token on disk, where every later step can read it.

**How.** Turn off credential persistence unless a later step truly needs to push.

**In our CI.** Every checkout step sets `persist-credentials: false`.

### 5. Never mix untrusted pull request code with secrets

**Why it matters.** A pull request from a stranger is untrusted code and text. The `pull_request_target` trigger runs with secrets and a write token, and pasting event text such as a pull request title into a shell command lets an attacker run commands.

**How.** Use the plain `pull_request` trigger for code you do not trust. Pass event data through environment variables, never directly into a script. Require approval before workflows run for first-time contributors.

**In our CI.** `ci.yml` uses the plain `pull_request` trigger and never the riskier pull_request_target one, and no step puts event text into a shell command.

### 6. Scan the whole git history for secrets, and never print them

**Why it matters.** A secret deleted in a later commit is still in history, and anyone can read it. Logs of public repositories can be read by anyone, so a scanner that prints the secret creates a second leak.

**How.** Fetch the full history, run a secret scanner over it, fail the build on a finding, and turn on redaction so values are masked. If a real secret is found, revoke it first, then clean the history.

**In our CI.** Job `secrets` uses `fetch-depth: 0`, runs gitleaks over the history with `--redact` and `--exit-code 1`.

### 7. Fail the build on serious vulnerabilities that already have a fix

**Why it matters.** A scanner nobody listens to is theater. Failing only on serious problems that can be fixed today keeps the signal useful, so people do not switch the gate off.

**How.** Scan dependencies, set a severity threshold, ignore findings with no fix yet, and make the scan fail the build.

**In our CI.** Job `dependencies` runs Trivy with `--severity HIGH,CRITICAL`, `--ignore-unfixed` and `--exit-code 1`.

### 8. Install only from the lockfile

**Why it matters.** Without a lockfile, the build may pick up a newer, possibly compromised, version of a library than the one you tested.

**How.** Commit the lockfile and use the install command that fails if it is out of date, such as `npm ci`, `pip install --require-hashes` or `uv sync --locked`.

**In our CI.** Jobs `test` and `lint` run `uv sync --locked`.

### 9. Check style, likely bugs, security rules and types

**Why it matters.** Many security bugs are ordinary bugs: a swallowed error, a wrong type, an unsafe call. A linter and a type checker find them before a reviewer has to.

**How.** Run a linter with security rules, a formatter in check mode, and a strict type checker. Make all of them fail the build.

**In our CI.** Job `lint` runs `ruff check .`, `ruff format --check .` and `mypy`, with the security rules (`S`) switched on in `ruff.toml`. It also runs `shellcheck` on the shell scripts, where a quoting mistake can become a security hole.

### 10. Put a time limit on every job

**Why it matters.** A hung or hijacked job can burn your build minutes and hide a problem for hours.

**How.** Set a timeout on every job, a little above its normal run time.

**In our CI.** Every job in `ci.yml` has `timeout-minutes`.

### 11. Test the pipeline itself

**Why it matters.** Pipelines are code, and they quietly lose protections in later edits: someone removes a flag, unpins an action, or widens a permission.

**How.** Write tests that read the workflow file and fail if a protection disappears.

**In our CI.** Job `test` runs `tests/test_ci_workflow.py`, which checks pinned hashes, read-only permissions, checksum verification, `--redact`, `fetch-depth: 0` and more.

### 12. Read all scanner results in one place, and fail when a scanner goes missing

**Why it matters.** Every scanner prints its own format and has its own exit code. A scanner that quietly stops running looks exactly like a clean result, because nothing is reported.

**How.** Let each scanner save its report as a file without deciding the result. Then run one step that reads every report, applies one policy, writes a summary, and fails when an expected report is missing or unreadable.

**In our CI.** The job `review` saves the gitleaks, Trivy and zizmor reports, then runs our own reusable Action (`uses: ./`, see [using it in your pipeline](github-action.md)) with `require: trivy,gitleaks,zizmor` and `fail-on: high`, so a missing scanner is an error and the result appears on the run page.

### 13. Audit the workflow files themselves

**Why it matters.** A workflow file is code that runs with your repository's secrets. An unpinned action, a risky trigger or a pasted pull request title can hand those secrets to an attacker, and none of the other scanners look at these files.

**How.** Run a scanner built for workflow files, such as zizmor, in the first stage next to the other source scanners. Save its report as a file, run it offline so it needs no token, and let the one review step decide pass or fail, because zizmor itself exits 0 when it writes a report.

**In our CI.** The job `review` runs `uv run --locked zizmor --offline --persona "$ZIZMOR_PERSONA" --format sarif` on the repository and saves the report next to the others. The setting `ZIZMOR_PERSONA` is `pedantic` here, the most thorough everyday choice. zizmor comes from the lock file, so its version and file hashes are fixed. The report is required by `require: trivy,gitleaks,zizmor`, so a missing report is an error. See [reviewing workflows](workflow-review.md).

## Not in our pipeline yet

Honest gaps. These are worth considering for your own pipeline, and some are on this project's roadmap.

- **Branch protection and required reviews.** The main branch should accept changes only through reviewed pull requests with passing checks.
- **Dependency update bot** (Dependabot or Renovate), so pinned versions do not rot.
- **Static analysis of your own code** (for example Semgrep) for flaws in what you write, not only in your libraries.
- **Container and infrastructure scanning**, for Dockerfiles, Kubernetes manifests and Terraform.
- **SBOM and signing.** Produce a software bill of materials and sign build artifacts so users can verify what they run.
- **Short-lived cloud credentials (OIDC)** instead of long-lived keys stored as secrets.
- **Dynamic testing (DAST)** against a running test environment.
- **Pre-commit secret scanning** on developers' machines, to catch leaks before they are committed.
