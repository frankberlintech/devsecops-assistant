# 0007. No DefectDojo integration for now

- Status: Accepted
- Date: 2026-12-26

## Context

DefectDojo is an open-source platform that stores findings from many scanners, removes duplicates and tracks them over time. It could replace part of what we built. But it is a large service to run, and our goal is an assistant that explains findings and designs secure pipelines, not a findings database.

## Decision

We do not integrate with DefectDojo yet. We build our own small common finding shape and merge repeats within a report. We revisit this when a real user or company asks for it, most likely as a reader for DefectDojo exports.

## Consequences

- Less to run and maintain, and a simpler story for a single engineer.
- No tracking of findings over time or across scanners. We accept that for now.
- Because of the common finding shape (0005), adding a DefectDojo reader later is a contained change.
