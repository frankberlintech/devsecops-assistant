#!/bin/sh
# Turn on this project's git hooks for this clone (decision 0011).
# Run it once after cloning: sh scripts/install-hooks.sh
# It is safe to run again.

set -eu

here="$(cd "$(dirname "$0")" && pwd)"

if ! root="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)"; then
    echo "This is not inside a git repository, so no hooks were installed." >&2
    echo "Run this from a clone of the project (git must be installed)." >&2
    exit 1
fi

chmod +x "$root/scripts/hooks/pre-push"
git -C "$root" config core.hooksPath scripts/hooks

echo "Hooks are on. The pre-push hook now refuses direct pushes to master and main."
echo "Use a branch and a pull request instead. (git push --no-verify skips the hook.)"
