"""Guards for docs/github-action.md: the page people copy from must be safe to copy."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "github-action.md"
ACTION = ROOT / "action.yml"


def text():
    assert DOC.is_file(), "docs/github-action.md is missing"
    return DOC.read_text()


def test_the_page_has_a_title_and_a_copyable_example():
    page = text()
    assert page.startswith("# ")
    assert "```yaml" in page
    assert "uses: frankberlintech/devsecops-assistant@<full-commit-sha>" in page


def test_no_example_uses_a_moving_reference():
    """A tag or branch can be moved by someone else. Only a full commit hash is safe."""
    for reference in re.findall(r"uses:\s*(\S+)", text()):
        if reference.startswith("./"):
            continue
        assert reference.endswith("@<full-commit-sha>") or re.search(
            r"@[0-9a-f]{40}$", reference
        ), f"example is not pinned: {reference}"
    assert not re.search(r"uses:\s*\S+@(main|master|v\d)", text())


def test_the_page_says_to_pin_and_why():
    page = text().lower()
    assert "full commit" in page
    assert "pin" in page


def test_every_input_is_documented():
    page = text()
    names = re.findall(
        r"(?m)^  ([a-z-]+):\s*$",
        re.search(r"(?ms)^inputs:\s*$(.*?)^runs:", ACTION.read_text()).group(1),
    )
    assert names
    for name in names:
        assert f"`{name}`" in page, f"input {name} is not documented"


def test_the_example_keeps_permissions_read_only_and_runs_scanners_first():
    page = text()
    assert "contents: read" in page
    assert "actions/checkout@" not in page or "persist-credentials: false" in page
    assert "reports" in page


def test_the_page_explains_the_exit_codes_and_that_an_error_is_never_a_pass():
    page = text().lower()
    assert "exit code" in page or "exit codes" in page
    assert "never" in page and "error" in page


def test_the_page_says_the_action_does_not_run_scanners():
    assert "does not run" in text().lower()


def test_the_page_says_uploading_to_the_security_tab_needs_a_public_repository():
    page = text().lower()
    assert "sarif" in page
    assert "public" in page
