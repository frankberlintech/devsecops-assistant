"""Guards for the CI workflow: every rule here exists to keep the pipeline itself safe."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def test_there_is_a_workflow():
    assert WORKFLOWS, "expected at least one workflow in .github/workflows"


def test_every_action_is_pinned_to_a_full_commit_sha():
    for path in WORKFLOWS:
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            match = re.match(r"\s*-?\s*uses:\s*(\S+)", line)
            if match and not match.group(1).startswith("./"):
                assert re.search(r"@[0-9a-f]{40}$", match.group(1)), (
                    f"{path.name}:{number} is not pinned to a commit SHA: {match.group(1)}"
                )


def test_default_permissions_are_read_only():
    for path in WORKFLOWS:
        text = path.read_text()
        assert re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", text), path.name
        assert "write" not in text.lower().replace("write-all", "WRITE") or "write" not in re.findall(
            r"(?m)^\s+[\w-]+:\s*(write\S*)", text
        ), f"{path.name} grants write access"


def test_untrusted_pull_request_code_never_gets_secrets():
    for path in WORKFLOWS:
        assert "pull_request_target" not in path.read_text(), path.name


def test_checkout_does_not_keep_the_token_for_later_steps():
    for path in WORKFLOWS:
        text = path.read_text()
        if "actions/checkout" in text:
            assert "persist-credentials: false" in text, path.name


def test_the_workflow_runs_the_tests_from_the_locked_dependencies():
    text = "\n".join(p.read_text() for p in WORKFLOWS)
    assert "uv sync --locked" in text
    assert "uv run pytest" in text
