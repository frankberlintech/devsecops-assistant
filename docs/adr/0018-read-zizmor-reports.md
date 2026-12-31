# 0018. Review pipeline files by reading zizmor reports

- Status: Accepted
- Date: 2026-12-31

## Context

The tool read results for dependencies, secrets, code and infrastructure files. It said nothing about the pipeline itself: the GitHub Actions workflow files that run the scanners and deploy the code. A weak workflow can hand an attacker the repository's secrets, so a DevSecOps assistant should cover it.

The first idea was to write our own workflow reviewer. A good one already exists: zizmor, an open source tool that audits GitHub Actions files and writes SARIF. Copying it would be a weaker copy and a lot of work, and it is not what this project is for. The project reads scanner results and explains them.

## Decision

zizmor becomes the fifth scanner on the list, and its SARIF report is read by the existing SARIF reader (0014). There is no new parser.

- **One entry in the list.** The tool name `zizmor` in the report picks the scanner. The category is "misconfiguration".
- **Run it offline.** The documented command is `zizmor --offline --format sarif .`. Offline mode needs no GitHub token and makes no network call, so the pipeline needs no secret to run it. Four audits need the network and are skipped offline: `impostor-commit`, `ref-confusion`, `known-vulnerable-actions` and `stale-action-refs`. A team that wants them can run zizmor online and save the report in the same way.
- **zizmor's own rating wins.** Each result carries a `zizmor/severity` property (informational, low, medium, high). We map it to LOW, LOW, MEDIUM and HIGH. SARIF's three-step `level` is only the fallback when the property is missing or is a word we do not know. This is read for zizmor reports only, so no other tool's report can borrow it. zizmor has no critical rating, so a workflow finding is never CRITICAL.
- **Pass or fail is decided by `check`.** With `--format sarif`, zizmor always ends with exit code 0, even when it found problems. The build must not trust that code. `check` reads the report and decides, so findings at or above the limit fail the build.
- **Reviewed advice for the common rules.** Ten common rules have short advice written and reviewed by us: `unpinned-uses`, `template-injection`, `dangerous-triggers`, `artipacked`, `excessive-permissions`, `known-vulnerable-actions`, `cache-poisoning`, `secrets-inherit`, `github-env` and `overprovisioned-secrets`. Any other rule gets general advice and a link to zizmor's documentation. The scanner's own message is never used in the advice and stays labelled as scanner text (0004).
- **Waivers use zizmor's rule ids**, for example `id = "zizmor/unpinned-uses"` with the `path` of the workflow file (0015).
- **A real sample.** The tests use a real report made by zizmor from a fake, deliberately insecure workflow stored beside it in `tests/data/zizmor`. The report names the zizmor version that made it.

## Known limits

- **Findings ignored in the workflow disappear.** When a workflow line carries a `# zizmor: ignore[...]` comment, zizmor leaves that finding out of its SARIF report completely. Unlike Semgrep and Checkov, the tool cannot list it under "Suppressed in code", and `--strict-suppressions` cannot count it again. The ignore stays visible in the workflow file and in review, but not in our output. A team that wants every accepted finding listed should use a waiver instead of an inline ignore.
- **Offline skips four audits**, as above.
- **The default persona skips a top-level `permissions: write-all`.** zizmor reports that mistake at job level, but at workflow level only with `--persona pedantic` (or `auditor`). The stricter persona adds style notes rated Informational or Low. One visible setting, `ZIZMOR_PERSONA`, holds the choice in the scan step. This project's pipeline uses `pedantic`; the example job starts with `regular` so adoption stays easy. Tests check both settings and that a top-level `write-all` fails under `pedantic` and passes under `regular`.
- **Pipeline-wide order.** zizmor reads files only, so it belongs in the first stage with the other source scanners. Our check reads its report in the stage after.

## Consequences

- The tool now covers the pipeline files with a maintained scanner, with no new parser and no new way to trust text.
- This project's own CI runs zizmor in the `review` job and requires its report, so the project reviews its own workflows and is the first user of this scanner. zizmor is a locked development dependency, runs offline without a token, and its report is saved next to the others.
- Support for other pipeline tools (actionlint, Scorecard) works the same way: one entry and a real sample report, if they write SARIF.
