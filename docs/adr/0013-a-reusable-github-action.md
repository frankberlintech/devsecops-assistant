# 0013. A reusable GitHub Action

- Status: Accepted
- Date: 2026-12-28

## Context

The `check` command already gives a pipeline one verdict from many scan reports. To use it, another project would have to install the tool and build the right command by hand. Inputs in a workflow file can carry values that someone else controls, such as a branch name, so a careless step could turn a value into shell code or into an option that changes the result. For example, a folder named `--help` would print a help page and exit 0, which reads as a pass.

## Decision

We ship a composite Action, `action.yml`, in the repository root. Its one step runs `scripts/action-check.sh`. The rules are:

- Inputs reach the script only as environment variables. Nothing from a workflow is pasted into a command line.
- The script builds its arguments as an array. Options are written as `--name=value`, and the folder goes after `--`, so a value that starts with a dash is data and never an option.
- A yes or no input must be exactly true or false. Anything else is an error, exit code 2.
- The tool runs from locked dependencies, without the development tools, in an environment under the runner's temporary folder. Nothing is written into the repository being checked.
- The Action does not install or run scanners (0002). The user's own steps run them and save their reports in a folder (0009).
- The only action it uses is pinned to a full commit hash. It needs no secrets and no token.
- Our own `review` job uses it with `uses: ./`, so the project is its first user and every change to the Action is tested on GitHub's runners.
- Uploading SARIF to GitHub is a separate step for the user. We add it to our own pipeline when the repository goes public (0012).

## Consequences

- Another project adds the check with a few lines, and cannot weaken it by accident through an odd input value.
- The script can be tested on its own, with a stand-in for `uv`, and linted with shellcheck.
- Users must pin the Action to a full commit hash. The documentation says so. They cannot get fixes automatically from a tag.
- Each run installs the tool's dependencies, which costs some seconds.
- We would know the decision is wrong if an input value ever changes what the script runs, or if an error ends in a pass.
