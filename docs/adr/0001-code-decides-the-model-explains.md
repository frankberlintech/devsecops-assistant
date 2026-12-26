# 0001. Code decides priority, the model only explains

- Status: Accepted
- Date: 2026-12-26

## Context

An AI model can read a scan report and say what to fix first. But a model can be wrong, can be talked into things by text inside the data it reads, and gives different answers on different runs. A wrong "this is not a real problem" in a security tool is worse than no tool.

## Decision

Priority (do first, do soon, plan), counts, upgrade suggestions and all explanatory sentences are produced by reviewed code and templates. The model receives the result and explains or discusses it. It never decides what is urgent and never decides what is safe to ignore.

## Consequences

- Results are repeatable and testable: the same report always gives the same priority.
- Wording is less flexible than free model text, and new rules need a code change.
- The model cannot hide a real finding, because it does not choose which findings exist.
- Later, richer signals (for example exploit likelihood) are added as code, not as model judgment.
