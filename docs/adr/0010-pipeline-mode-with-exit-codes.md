# 0010. Pipeline mode with a command, exit codes and fixed outputs

- Status: Accepted
- Date: 2026-12-27

## Context

The tool must be usable as a step in a CI pipeline, not only as an MCP server behind a chat. A pipeline step needs a command, a pass or fail result, and output a person or another tool can read. It must give the same answer on every run.

## Decision

We add a command, `check <folder> --fail-on <severity>`, that uses the same readers, merging and priority code as the server. It needs no model. Exit code 0 means nothing at or above the chosen severity, 1 means findings at or above it, and 2 means a report was unreadable, unknown or malformed. Outputs are Markdown for the job summary, JSON, and SARIF. A reusable GitHub Action and a container image follow, with pinned versions and read-only permissions. An optional model explanation can be added to the summary, but priority and exit code always come from code (0001).

## Consequences

- Teams get one verdict across several tools and a readable summary on the run page.
- The result is repeatable, so a pipeline never fails at random.
- An error never passes as clean (0006). A missing or broken report fails the build.
- We must keep the command, the server and the Action on one shared engine, so they cannot drift apart.
- We use the command in our own CI first, so the project is its own first user.
