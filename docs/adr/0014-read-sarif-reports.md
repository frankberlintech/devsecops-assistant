# 0014. Read SARIF reports

- Status: Accepted
- Date: 2026-12-28

## Context

Until now each scanner needed its own hand-written reader, so a team using a scanner we had not built could not use the assistant. Many scanners can save their results as SARIF, the standard format that `check --sarif` already writes (0012). Reading SARIF lets one reader serve many tools. The danger is the opposite of what we want: a reader that accepts any file with a `runs` list would let an unknown or unfinished scan pass as "no findings".

## Decision

One reader, `scanners/sarif.py`, handles every SARIF scanner on our fixed list.

- **The scanner list stays fixed (0003).** SARIF names the tool that made it. We accept only tool names that a scanner on the menu claims in `registry.py` (`sarif_tool_names`). Today these are Semgrep and Checkov. An unknown tool name is an error that names the tool and lists what is supported. A report with runs from more than one tool is an error. Adding a scanner is one registry entry, not a new parser. Matching is exact, or the name followed by a space (so "Semgrep OSS" matches and "semgrepx" does not).
- **A broken scan never passes (0006).** A run whose `executionSuccessful` is false is an error. A run with no `results` list is an error, and so is a result that is not an object. An empty `results` list is a clean scan, because both tools write one when nothing is found.
- **Our own output is refused.** A file written by `check --sarif` is not a scanner report. If it sits in the reports folder, the next check stops with a message that says to write it outside the reports folder, instead of counting our own findings twice.
- **Severity.** A valid `security-severity` score (0 to 10, on the result or its rule) wins: 9 and above CRITICAL, 7 HIGH, 4 MEDIUM, otherwise LOW. A score that is not a number in range is ignored. Otherwise the `level` is used, from the result or the rule's default, and `warning` if neither is given, as the format says: error is HIGH, warning MEDIUM, note and none LOW, and anything else UNKNOWN. Semgrep puts the level on the rule, and Checkov marks almost every result as an error, so a team that wants only the worst failures sets `--fail-on critical` or relies on scores.
- **Suppressions.** A result is dropped only when it carries a suppression of kind `inSource` or `external` whose status is `accepted` or missing. Anything less, such as `underReview` or `rejected`, still counts.
- **What is copied.** Rule id, file and line, severity, and the message as untrusted `scanner_text` (0004). Code snippets, fixes, help text, fingerprints and every other field are never copied.
- **Both scanners read here are not secret scanners.** Secrets are read from gitleaks' own JSON, where redaction is checked (0001). No scanner read from SARIF may use the `secret` category.
- **File names.** Reports may end in `.sarif` as well as `.json`, with the same name rules and symlink checks.

## Consequences

- Semgrep and Checkov work in `check`, the Action and the MCP tools, and `--require semgrep` and `--require checkov` are valid. Both are on by default.
- Other SARIF scanners, such as CodeQL, come with one registry entry and a real sample file. They are not added until we have tested a real report from them.
- The two tool names were checked against real files made by Semgrep 1.190.0 and Checkov 3.4.18 (the samples in `sample_reports/`). A tool that changes its name in a later version becomes an error until we add the new name, which fails safe.
- A scan that skips some files but still finishes successfully produces a normal report. We do not yet read tool notifications about partly scanned code.
