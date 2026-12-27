# 0009. Reports arrive as files in a folder

- Status: Accepted
- Date: 2026-12-27

## Context

The server only reads reports (0002), but we had not decided how a report gets from a pipeline to the tool. The options are: the tool runs in the same job as the scanners and reads their files; the pipeline saves reports as build artifacts and someone downloads them; the tool fetches artifacts or findings through a CI or code-hosting API; or every result goes to a central platform and the tool reads from there (see 0007).

## Decision

Version 1 has one contract: the tool reads a folder of report files. Every CI system can write files and read exit codes, so this makes the tool portable across GitHub Actions, GitLab CI, Jenkins and a laptop. Fetching from APIs and artifact stores is added later as separate, optional fetcher pieces that drop files into the same folder. The core never calls a network and never holds CI credentials.

## Consequences

- No accounts, tokens or network access are needed to run version 1.
- Someone or something must put the files in the folder. In a pipeline that is the job itself; for assistant mode on a laptop it is a download.
- Fetchers will need their own read-only credentials, permissions and audit entries. They are version 2 work.
- Guardrails for reading files (strict names, size caps, no symlinks, untrusted text) apply to every file, wherever it came from.
