# Accept a finding for a while: waivers and suppressions

Sometimes a finding is a false alarm, or a real risk the team has chosen to live with for now. If the only choice were "fail" or "turn the check off", people would turn it off. So the check lets you accept a finding in two ways. Both keep the finding visible.

An accepted finding never fails the build. But the summary always lists it, with who accepted it and until when. Nothing is hidden.

## 1. Suppressed in code

Semgrep (`# nosemgrep: rule-id`) and Checkov (`# checkov:skip=CKV_AWS_20:reason`) let you mark a line in your own code. Both tools keep the marked result in their SARIF report and label it as suppressed. The check reads that label.

By default these findings do not fail the build, and they are listed under **Suppressed in code**. The list says whether a justification was given, but it does not print the justification itself, because that is free text written outside this tool. The text is in the JSON file, labelled as scanner text.

If you want them to count like any other finding, add `--strict-suppressions` (Action input `strict-suppressions: true`).

## 2. The waiver file

A waiver file is a TOML file you keep in your repository and review like code. Pass it with `--waivers FILE` (Action input `waivers-file`).

```toml
[[waiver]]
scanner = "semgrep"
id      = "python.lang.security.audit.subprocess-shell-true"
path    = "src/app.py"          # optional: the one file the waiver covers
reason  = "The command comes from our own fixed config, never from users."
owner   = "frank"
created = 2026-12-29
expires = 2027-03-31
```

Every key except `path` is required. The file is read strictly. A key that is misspelled, a bad date, or a scanner that is not on the list is an error (exit code 2), never a quiet "no waivers".

| Key | Rule |
|---|---|
| `scanner` | `trivy`, `semgrep` or `checkov`. |
| `id` | One exact rule or vulnerability id. No wildcards. |
| `path` | One relative file path. No wildcards, no `..`, no line number. Leave it out to cover the id everywhere. |
| `reason` | 10 to 300 plain characters. |
| `owner` | Who is responsible, up to 60 characters. |
| `created` | A date, not in the future. |
| `expires` | A date after `created`, at most 365 days later. |

### How a waiver matches

A waiver matches when the scanner and the id are equal, and the file is equal if you gave a `path`. It never matches by line number, because lines move. If one waiver names the file and another covers the id everywhere, the one that names the file is used.

### What a waiver can never do

- **Secrets cannot be waived.** A leaked secret must be revoked, and hiding it would hide a real breach. A waiver for `gitleaks` is an error, and a secret that a waiver matches still counts.
- **A CRITICAL finding can only be waived for 30 days or less** (`expires` minus `created`). A longer waiver does not apply to it, and the summary says so.
- **A waiver ends.** From the day after `expires`, it is not applied, and the finding counts again. The summary lists the expired waiver so it can be renewed or removed.

### What the summary shows

- **Waived**: each finding, with the owner, the expiry date and the reason.
- **Waivers not applied**: a matching waiver that was refused, and why.
- **Waiver notes**: waivers that have expired, waivers that end within 14 days while in use, and waivers that matched nothing (remove them once the finding is fixed).

## Keep the waiver file safe

A pull request can add a waiver for its own finding. So the waiver file needs a reviewer. Add it to your `CODEOWNERS` file so the security owner must approve changes to it, and protect your main branch so no one can skip that review. A later version will be able to read the waiver file from the base branch, which a pull request cannot change.

## Limits

- A finding that your scanner already hides with its own ignore file (for example `.trivyignore`) never reaches this tool, so it cannot be listed. Prefer this waiver file, because it is visible and expires.
- Findings that someone dismissed in GitHub's Security tab are stored by GitHub, not in your reports, so the check cannot see them yet.
- Waivers match a vulnerability id for every package. They cannot yet name one package.

See [decision 0015](adr/0015-accept-known-findings.md) for the reasons behind these rules.
