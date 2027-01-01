# Releasing

A release gives adopters a name to look for (`v0.1.0`) and a full commit hash to pin. The pin rule does not change: people write the full 40-character hash after the `@` in their workflow, never the tag, because a tag can be moved. The release exists to make that hash easy to find and to check.

## Before you tag

1. You are on `master` and it matches GitHub: `git switch master && git pull`, then `git status` shows nothing to commit.
2. The latest run on `master` has all five required checks green (test, lint, secrets, dependencies, review).
3. The AI connection test in [ai-connection-test.md](ai-connection-test.md) has been run with at least one real AI, and the results table is saved or summarised in the release notes. Write down any failure honestly.
4. Nothing in the repository holds a real token, key or personal address. The secret scan in the pipeline is not a substitute for looking.

## Create the release

1. On GitHub, open Releases and choose to draft a new release.
2. Create the tag `v0.1.0` from `master`. Do not use a branch name as the tag.
3. Publish it as a normal release. A first release can be marked as a pre-release.

## Write the release notes

Start with what changed in plain words, then add this block. Get the hash from a clone at the tagged commit with `git rev-parse HEAD`, and copy all 40 characters:

```text
Reviewed commit: <full-commit-sha>

To use this release, pin the full hash, not the tag:

    uses: frankberlintech/devsecops-assistant@<full-commit-sha> # v0.1.0
```

Add the test count and the known limits from the README. Do not move a tag after you publish it. If something is wrong, publish a new version, such as `v0.1.1`, and say so in its notes.

## Check it from outside

From any folder, ask GitHub what the tag points to:

```text
git ls-remote https://github.com/frankberlintech/devsecops-assistant refs/tags/v0.1.0
```

The hash it prints must be the same 40 characters as in the release notes. If it is not, stop and fix the notes before anyone copies them. Then copy `docs/examples/quick-start-job.yml` into a scratch repository, put the hash in `<full-commit-sha>`, and open a pull request. The review step should pass on a clean repository.
