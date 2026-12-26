# 0005. One common finding shape, one adapter per scanner

- Status: Accepted
- Date: 2026-12-26

## Context

Every scanner has its own report format. If each tool returned its own format, every new scanner would need new output code, new wording and new tests, and users would need to learn each format.

## Decision

Each scanner has a small adapter that turns its report into a common `Finding` (category, severity, id, location, scanner title kept apart, whether a fix exists, details). Priority, wording, sorting, merging of repeats, the overview sentence and the actions list all work on that one shape. Output comes in two modes: `summary` for seniors and `guided` for juniors.

## Consequences

- Adding a scanner means writing one adapter, then reusing everything else.
- The common shape can hide scanner-specific detail, so useful extras go in `details`.
- Repeated findings are merged within a report. Merging across scanners and across time is not done yet.
