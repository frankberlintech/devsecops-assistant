# 0011. Protect the main branch

- Status: Accepted
- Date: 2026-12-27

## Context

Nobody should change `master` without a review and green checks, not even the owner by accident. GitHub can enforce this with a branch ruleset. But a ruleset is not enforced on a private repository on a free plan. GitHub shows a banner saying so. The ruleset is enforced for free on a public repository. This project is private for now and will go public as open source later.

## Decision

We write the ruleset now and accept that it does nothing until the repository goes public. It targets `master`, has an empty bypass list, requires a pull request, blocks force pushes and deletion, and requires these checks to pass: `test`, `lint`, `secrets`, `dependencies` and `review`.

Until then a local guard does the job. The file `scripts/hooks/pre-push` refuses any push to `master` or `main`. Each clone turns it on once with `sh scripts/install-hooks.sh`. The work flow is always the same: `git switch -c my-change`, push the branch, open a pull request, wait for green checks, merge on GitHub.

When the repository goes public we check that GitHub now enforces the ruleset, by trying a direct push to `master` and expecting a refusal.

## Consequences

- The habit of branch, pull request and green checks starts now, so it is already normal on the day the rules become real.
- The local hook is a guard against accidents, not a lock. A developer can skip it with `git push --no-verify`, and it only protects clones where it was installed. Real enforcement waits for the public repository.
- When a CI job is added or renamed, the ruleset's required checks must change with it. A test keeps this record in step with the jobs in `ci.yml`.
- We avoid paying for a GitHub Team plan only to enforce rules on a private project.
- We would know the decision is wrong if a direct push to `master` still works after the repository is public.
