# 0016. Release under the Apache License 2.0

- Status: Accepted
- Date: 2026-12-30

## Context

The project is about to become public. Without a licence, all rights stay reserved and nobody may legally use, copy or change it, which defeats the purpose of showing it and of letting companies try it. The tool is meant to run inside other people's pipelines, so companies must be comfortable adopting it.

## Decision

The project is released under the Apache License 2.0. The full, unchanged text is in the `LICENSE` file.

The reasons are that it is permissive, it includes an explicit patent grant and a clause that protects contributors, and it is widely accepted by company legal teams. MIT is shorter but has no patent grant. The AGPL asks anyone who runs a modified version as a service to share their changes, which some companies avoid, and that would slow adoption.

The copyright line in the README names the author. Contributions are accepted under the same licence.

## Consequences

- Anyone may use, change and share the tool, including inside a company, as long as they keep the licence and notices.
- The licence gives no warranty. The README and `SECURITY.md` say how to report problems.
- Changing the licence later would need agreement from every contributor, so it is decided before the first outside contribution.
- The licence applies to the code and documents in this repository, not to the scanners the tool reads reports from. Those keep their own licences.
