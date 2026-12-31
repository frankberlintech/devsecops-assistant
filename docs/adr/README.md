# Architecture decision records

Short notes on the important decisions behind this project: what we faced, what we chose, why, and what we gave up. Each record is one decision. A decision is never deleted. If it changes, a new record replaces it and the old one is marked as superseded.

| No. | Decision | Status |
|---|---|---|
| [0001](0001-code-decides-the-model-explains.md) | Code decides priority, the model only explains | Accepted |
| [0002](0002-server-reads-reports-and-never-runs-scanners.md) | The server reads reports and never runs scanners | Accepted |
| [0003](0003-fixed-scanner-list-switched-by-an-administrator.md) | A fixed scanner list, switched by an administrator | Accepted |
| [0004](0004-scanner-text-is-untrusted.md) | Scanner text is untrusted data | Accepted |
| [0005](0005-one-common-finding-shape.md) | One common finding shape, one adapter per scanner | Accepted |
| [0006](0006-unknown-or-malformed-reports-are-errors.md) | Unknown or malformed reports are errors, never clean | Accepted |
| [0007](0007-no-defectdojo-integration-for-now.md) | No DefectDojo integration for now | Accepted |
| [0008](0008-cover-every-pipeline-tool-not-only-scanners.md) | Cover every pipeline tool, not only scanners | Accepted |
| [0009](0009-reports-arrive-as-files-in-a-folder.md) | Reports arrive as files in a folder | Accepted |
| [0010](0010-pipeline-mode-with-exit-codes.md) | Pipeline mode with a command, exit codes and fixed outputs | Accepted |
| [0011](0011-protect-the-main-branch.md) | Protect the main branch | Accepted |
| [0012](0012-sarif-output-for-the-security-tab.md) | SARIF output for the Security tab | Accepted |
| [0013](0013-a-reusable-github-action.md) | A reusable GitHub Action | Accepted |
| [0014](0014-read-sarif-reports.md) | Read SARIF reports | Accepted |
| [0015](0015-accept-known-findings.md) | Accept known findings: suppressions in the scanner and a waiver file | Accepted |
| [0016](0016-apache-2-licence.md) | Release under the Apache License 2.0 | Accepted |
| [0017](0017-publish-a-static-project-site.md) | Publish a small static project site | Accepted |
| [0018](0018-read-zizmor-reports.md) | Review pipeline files by reading zizmor reports | Accepted |

New record: copy [0000-template.md](0000-template.md), number it next, and add a row above.
