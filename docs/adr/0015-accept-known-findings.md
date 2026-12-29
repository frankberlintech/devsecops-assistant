# 0015. Accept known findings: suppressions in the scanner and a waiver file

- Status: Accepted
- Date: 2026-12-29

## Context

Any finding at or above the limit fails the build. A real team will meet a false positive, or a risk it has chosen to accept for now, and needs a way to say so. Without one, people raise the limit for everything or switch the check off, and the tool stops protecting anything.

Other tools solve this with ignore files, inline comments and dismissals in a web page, and each has a weakness. Some ignores never expire (Trivy's plain `.trivyignore`, and Snyk when `expires` is left out). Some findings vanish with no trace in the report. Matching by line number breaks when the code moves. Dismissals in a web page live outside the repository, so no pull request reviews them.

Two things already exist in our code. Semgrep and Checkov keep a finding that was suppressed in code (`# nosemgrep`, `checkov:skip`) in their SARIF, marked as suppressed (0014). Until now our reader dropped those results silently, so a reviewer could not see them.

## Decision

**1. Suppressions made in the scanner are kept, shown and not counted.** A SARIF result with a suppression of kind `inSource` or `external` and a status of `accepted` (or no status) is read as before, but it is no longer dropped. It is held apart from the findings. It does not block, and the summary always says how many there are and lists them with their rule id and file. The text and Markdown output say only whether a justification was given. The justification text itself appears in the JSON file, labelled as untrusted scanner text (0004). `--strict-suppressions` ignores the markers, so those findings count like any other. Anything less than a clear acceptance, such as `underReview` or `rejected`, is an ordinary finding, as in 0014.

**2. A waiver file, passed with `--waivers FILE`.** It is TOML, because Python reads it with no extra dependency, it allows comments and it cannot run code. It holds one table per waiver:

```toml
[[waiver]]
scanner = "semgrep"
id      = "demo.shell-true"
path    = "src/app.py"          # optional: the file the waiver covers
reason  = "Input comes from our own fixed config, never from users."
owner   = "frank"
created = 2026-12-29
expires = 2027-03-31
```

**3. The file is checked strictly, and a bad file is an error.** A missing file, a file that is not valid TOML, a file over 256 KB or with more than 1000 waivers, an unknown key, a missing or wrongly typed field, a scanner that is not on the list, or two waivers for the same scanner, id and path all give exit 2 (0006). Dates must be real TOML dates. The reason is 10 to 300 plain characters. The `id` has no wildcards, and the `path` is a plain relative file path with no `..`, no wildcard and no line number.

**4. Matching is exact.** A waiver applies to a finding when the scanner and the id are equal and, if a path is given, the finding's file is equal. It never matches by line, because lines move. Waivers are applied before repeated findings are merged, so a path-scoped waiver covers only the places in that file and the rest stay visible. A waiver without a path covers that id everywhere in the reports (for a vulnerability, every package with that CVE).

**5. Limits that cannot be waived or stretched.**
- A secret can never be waived. A leaked secret must be rotated, and waiving it would hide a real breach. A waiver naming a scanner that reports secrets (gitleaks) is an error, and any secret finding that a waiver would match stays blocking, with a note.
- `created` may not be in the future, `expires` must be after `created`, and the window may not be longer than 365 days.
- A CRITICAL finding may only be waived for 30 days or less. A longer waiver is not applied to it, and a note says so.

**6. Expiry makes the finding count again.** A waiver whose `expires` date has passed is no longer applied. The finding blocks as usual (exit 1), and a note names the expired waiver. This is the normal end of a waiver, not a setup error. A waiver that expires within 14 days is flagged while it is in use.

**7. Waived findings are never hidden.** The summary lists each one with the scanner, id, file, owner, expiry and the reason. Notes name every waiver that is expired, not applied or matched nothing (so a fixed finding does not leave a stale waiver behind). The JSON file lists them all. Our own SARIF file holds only the findings that still count.

**8. The waiver file belongs to the repository, so it needs a reviewer.** A pull request can add a waiver for its own finding. The file should be protected with CODEOWNERS and, once the repository is public, the branch ruleset. Reading the file from the base branch, which a pull request cannot change, is planned later. The Action gets two inputs, `waivers-file` and `strict-suppressions`.

**9. The date.** "Today" is the runner's clock. There is no setting or environment variable to change it, because a way to move the date would be a way to extend every waiver.

## Consequences

- A team can adopt the tool on a project with old findings and block only new ones, one reviewed entry at a time.
- Findings that the scanner itself ignores (for example `.trivyignore`) never reach us, so we cannot list them. The docs recommend this waiver file instead of scanner-side ignore files.
- Not done in this step: generating waivers for every current finding (a baseline), showing waived findings in the MCP tools, reading dismissals made in GitHub's Security tab (that needs a token and belongs with the live tools), and writing suppressions into our own SARIF file.
- Package-level waivers (one package only, not every package with the same CVE) are not supported yet.
