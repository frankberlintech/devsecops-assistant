# 0012. SARIF output for the Security tab

- Status: Accepted
- Date: 2026-12-27

## Context

Teams want scan findings where they already look: GitHub's Security tab. GitHub reads SARIF 2.1.0, an open format that many tools share. Our `check` command already has all the findings, so it can write them. Two facts shape the design. Scanner output is untrusted, and a SARIF file that looks empty makes GitHub close every open alert. Also, code scanning is for public repositories and for organisation repositories with GitHub Code Security. A private personal repository on a free plan cannot show the results yet.

## Decision

`check --sarif FILE` writes one SARIF 2.1.0 run that holds every finding, not only the ones that fail the build. We follow these rules:

- Only our own reviewed wording goes in. No secret value and no scanner free text is ever written.
- A path that could point outside the repository (absolute, `..`, a URL scheme, a drive letter, backslashes) is never written as a location. The finding stays in the file, and the run records how many findings have no location in `resultsWithoutLocation`. GitHub shows only results that have a location, so those appear in the summary and JSON but not in the Security tab.
- A run holds at most 5,000 results, because GitHub keeps no more. The most urgent come first, and the run records how many were left out in `resultsOmitted`.
- When the check ends in an error, no file is written. An empty file would tell GitHub that every alert is fixed, which breaks the rule that an error is never clean (0006).
- The same input gives the same file, byte for byte.

Sending the file to GitHub is a separate pipeline step that uses GitHub's own upload action. We add it when the repository goes public, because it cannot work on a private repository on a free plan.

## Consequences

- Findings can show up as alerts in the Security tab, filtered by rule, level and scanner.
- Until the repository is public, the file can still be written and checked, and we can open it in a SARIF viewer.
- Findings with an unsafe or missing path do not become alerts. This costs some visibility and keeps untrusted paths out of GitHub.
- We would know the decision is wrong if GitHub rejects our files, or if an alert appears for a path outside the repository.
