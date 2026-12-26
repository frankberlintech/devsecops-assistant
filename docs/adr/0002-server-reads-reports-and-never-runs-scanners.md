# 0002. The server reads reports and never runs scanners

- Status: Accepted
- Date: 2026-12-26

## Context

The assistant could run Trivy, gitleaks and others itself. That would give it the ability to execute programs and reach the network, so a successful attack on the assistant would reach much further. Pipelines already run scanners and produce report files.

## Decision

Scanners run in the user's pipeline. The assistant only reads the report files they leave in one configured folder. Every tool is annotated read-only.

## Consequences

- A much smaller attack surface: no command execution, no scanner credentials inside the server.
- The assistant sees only what the pipeline produced, and reports can be stale.
- Reading is limited to one folder, with path-traversal and symlink checks, size caps and an audit log of every call.
- Actions that change things (pull requests, cloud changes) are a separate, later decision with human approval.
