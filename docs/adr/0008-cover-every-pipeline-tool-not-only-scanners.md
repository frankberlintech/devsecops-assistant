# 0008. Cover every pipeline tool, not only scanners

- Status: Accepted
- Date: 2026-12-27

## Context

The project began as a reader for security scanner results, so the code talks about scanners and findings (0005). A real pipeline produces much more: test results, linter and type-check output, coverage, build and deploy status, Terraform plans, SBOMs and image signatures. Engineers need one place that tells them what matters across all of it. A failed test and a leaked secret are different kinds of result, but both need a priority and a next action.

## Decision

The goal of the tool is to cover almost every tool in a pipeline, not only scanners. We keep one reader per tool and one common result shape (extending 0005). The shape gets a wider set of categories, starting with test failures, and the word "scanner" in the code and registry is replaced by "tool" in a later, test-first change. Security results stay the first and best-supported category.

## Consequences

- Version 1 ships with a small set of readers: Trivy, gitleaks, Semgrep and test results. Others are added one at a time.
- The registry must allow a tool to produce more than one category. This was already on the roadmap for the Semgrep reader.
- Priority rules must be written per category. A failing test and a critical vulnerability are ranked by code, never by the model (0001).
- Risk: the scope grows without limit. We guard against that by adding a reader only when a real pipeline uses that tool.
