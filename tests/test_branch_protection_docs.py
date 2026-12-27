"""Guards for decision 0011, so the record cannot drift away from what the project does.

The decision says the repository's ruleset is written but not enforced while the repository
is private, and that a local hook does the job until then. These tests keep the record
honest: it must say so plainly, name the real hook, and list every real CI check.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adr"
CI = ROOT / ".github" / "workflows" / "ci.yml"


def adr():
    files = sorted(ADR_DIR.glob("0011-*.md"))
    assert len(files) == 1, "expected exactly one docs/adr/0011-*.md"
    return files[0]


def body():
    return adr().read_text()


def ci_job_names():
    return re.findall(r"(?m)^  ([a-z][a-z-]*):\s*$", CI.read_text().split("\njobs:\n", 1)[1])


def test_the_record_has_the_standard_shape():
    text = body()
    assert text.startswith("# 0011. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text


def test_the_file_name_matches_the_title():
    assert adr().name == "0011-protect-the-main-branch.md"
    assert "Protect the main branch" in body().splitlines()[0]


def test_it_says_plainly_that_the_ruleset_is_not_enforced_while_private():
    text = body().lower()
    assert "not enforced" in text
    assert "private" in text
    assert "public" in text


def test_it_names_the_real_hook_and_installer():
    text = body()
    assert "scripts/hooks/pre-push" in text
    assert "scripts/install-hooks.sh" in text
    assert (ROOT / "scripts" / "hooks" / "pre-push").is_file()
    assert (ROOT / "scripts" / "install-hooks.sh").is_file()


def test_it_is_honest_that_the_hook_can_be_skipped():
    assert "--no-verify" in body()


def test_it_lists_every_ci_job_as_a_required_check():
    text = body()
    jobs = ci_job_names()
    assert jobs, "could not read the jobs from ci.yml"
    for name in jobs:
        assert f"`{name}`" in text, f"CI job {name!r} is not listed as a required check"


def test_it_says_the_work_flow_is_branch_then_pull_request():
    text = body()
    assert "pull request" in text
    assert "git switch -c" in text


def test_it_says_what_must_be_done_when_the_repo_goes_public():
    text = body().lower()
    assert "go public" in text or "goes public" in text or "going public" in text
    assert "ruleset" in text


def test_the_index_lists_it():
    index = (ADR_DIR / "README.md").read_text()
    assert "[0011](0011-protect-the-main-branch.md)" in index
    assert "Protect the main branch" in index
