# Security policy

This tool reads security scan results and helps people act on them, so its own security matters. Thank you for taking the time to report a problem.

## Report a vulnerability privately

Please do not open a public issue for a security problem.

Use GitHub's private reporting instead: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainer can see the report.

Please include:
- what you found and where (the file or tool involved)
- the steps to reproduce it, using fictional data
- what an attacker could do with it

Never paste a real secret, token, password or customer data into a report. If you found a real leaked secret, revoke it first.

## What counts

Examples of what we want to hear about:
- a way for a crafted report file to make the tool read files outside the reports folder
- a way for scanner text, a waiver file or a report to change what the tool does, for example prompt injection that makes the assistant act on its own
- a secret value that appears in output, in the audit log or in a summary
- a way to make a failing check pass, or an error look like a pass
- a weakness in the GitHub Action or in this repository's pipeline

## What to expect

This is a personal open-source project, so there is no formal service level. I aim to acknowledge a report within a few days, tell you what I decide, and credit you in the fix if you want that. Please give me reasonable time to fix a problem before you share it publicly.

## Supported versions

The project has no numbered releases yet. Only the latest commit on the `master` branch is supported.

## Design

How the tool protects itself is described in the [design decisions](docs/adr/README.md) and in the Guardrails section of the [README](README.md).
