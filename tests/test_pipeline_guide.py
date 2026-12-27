"""The secure pipeline guide must stay true to the real CI file."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "secure-pipeline.md"
CI = ROOT / ".github" / "workflows" / "ci.yml"


def guide_text() -> str:
    return GUIDE.read_text()


def controls() -> list[str]:
    """The text of each numbered control section."""
    parts = re.split(r"(?m)^### \d+\. ", guide_text())
    return parts[1:]


def test_the_guide_exists_and_has_at_least_ten_controls():
    assert GUIDE.exists()
    assert len(controls()) >= 10


def test_every_control_explains_why_and_how_to_do_it():
    for section in controls():
        title = section.splitlines()[0]
        for label in ("**Why it matters.**", "**How.**", "**In our CI.**"):
            assert label in section, f"control '{title}' is missing {label}"


def test_every_ci_job_the_guide_mentions_really_exists():
    jobs = set(re.findall(r"(?m)^  ([a-z-]+):\s*$", CI.read_text().split("jobs:", 1)[1]))
    mentioned = set(re.findall(r"job `([a-z-]+)`", guide_text()))
    assert mentioned, "the guide should point at real jobs"
    assert mentioned <= jobs, f"unknown jobs in guide: {mentioned - jobs}"
    assert jobs <= mentioned, f"jobs the guide never explains: {jobs - mentioned}"


def test_everything_the_guide_quotes_as_in_our_ci_is_really_in_ci_yml():
    ci = CI.read_text()
    checked = 0
    for section in controls():
        paragraph = next(p for p in section.split("\n\n") if p.startswith("**In our CI.**"))
        for snippet in re.findall(r"`([^`]+)`", paragraph):
            in_repo = (ROOT / snippet).exists() or snippet == "ci.yml"
            assert snippet in ci or in_repo, (
                f"guide says '{snippet}' is in our CI, but ci.yml does not contain it"
            )
            checked += 1
    assert checked >= 15


def test_the_guide_is_honest_about_what_our_pipeline_does_not_do_yet():
    text = guide_text()
    assert "## Not in our pipeline yet" in text
    assert "SBOM" in text and "branch protection" in text.lower()


def test_the_guide_is_linked_from_the_readme():
    assert "docs/secure-pipeline.md" in (ROOT / "README.md").read_text()
