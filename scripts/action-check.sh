#!/bin/bash
# Run `devsecops-assistant check` for the GitHub Action (decision 0013).
#
# Everything arrives as environment variables set by action.yml, never pasted into this
# script, so a value from a workflow can never become shell code. The arguments are built
# as an array, options are written as --name=value, and the folder goes after "--", so a
# value that starts with "-" is data and can never act as an option. A yes/no input must
# be exactly true or false. Anything else is an error, and an error never passes.

set -euo pipefail

die() {
    echo "devsecops-assistant action: $*" >&2
    exit 2
}

reports="${INPUT_REPORTS:-}"
[ -n "$reports" ] || die "the 'reports' input is required: the folder that holds the scan reports."

args=(check "--fail-on=${INPUT_FAIL_ON:-high}")

if [ -n "${INPUT_REQUIRE:-}" ]; then
    args+=("--require=$INPUT_REQUIRE")
fi

case "${INPUT_ALLOW_SECRETS:-false}" in
    true) args+=(--allow-secrets) ;;
    false) ;;
    *) die "'allow-secrets' must be exactly true or false." ;;
esac

case "${INPUT_SUMMARY:-true}" in
    true)
        if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
            args+=("--summary=$GITHUB_STEP_SUMMARY")
        fi
        ;;
    false) ;;
    *) die "'summary' must be exactly true or false." ;;
esac

if [ -n "${INPUT_WAIVERS_FILE:-}" ]; then
    args+=("--waivers=$INPUT_WAIVERS_FILE")
fi

case "${INPUT_STRICT_SUPPRESSIONS:-false}" in
    true) args+=(--strict-suppressions) ;;
    false) ;;
    *) die "'strict-suppressions' must be exactly true or false." ;;
esac

if [ -n "${INPUT_SARIF_FILE:-}" ]; then
    args+=("--sarif=$INPUT_SARIF_FILE")
fi
if [ -n "${INPUT_JSON_FILE:-}" ]; then
    args+=("--json=$INPUT_JSON_FILE")
fi

# The tool's own folder is where this script lives. Its environment goes in the runner's
# temporary folder, so nothing is written into the repository being checked.
tool_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
export UV_PROJECT_ENVIRONMENT="${RUNNER_TEMP:-/tmp}/devsecops-assistant-venv"

exec uv run --locked --no-dev --project "$tool_dir" devsecops-assistant "${args[@]}" -- "$reports"
