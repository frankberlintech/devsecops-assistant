"""Guards for decision 0013, so the record matches the Action we really ship."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adr"


def adr():
    files = sorted(ADR_DIR.glob("0013-*.md"))
    assert len(files) == 1, "expected exactly one docs/adr/0013-*.md"
    return files[0]


def body():
    return adr().read_text()


def test_the_record_has_the_standard_shape():
    text = body()
    assert text.startswith("# 0013. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text


def test_the_file_name_matches_the_title():
    assert adr().name == "0013-a-reusable-github-action.md"
    assert "A reusable GitHub Action" in body().splitlines()[0]


def test_it_names_the_real_files():
    text = body()
    assert "action.yml" in text
    assert "scripts/action-check.sh" in text
    assert (ROOT / "action.yml").is_file()
    assert (ROOT / "scripts" / "action-check.sh").is_file()


def test_it_explains_how_untrusted_values_are_kept_from_becoming_code():
    text = body().lower()
    assert "environment variable" in text
    assert "--" in body()
    assert "exactly true or false" in text


def test_it_says_the_action_does_not_install_or_run_scanners():
    text = body().lower()
    assert "does not install" in text
    assert "0002" in text


def test_it_says_our_own_pipeline_uses_it():
    text = body()
    assert "`review`" in text
    assert "first user" in text.lower() or "uses it itself" in text.lower()


def test_it_says_upload_to_github_waits_for_a_public_repository():
    text = body().lower()
    assert "upload" in text
    assert "public" in text


def test_the_index_lists_it():
    index = (ADR_DIR / "README.md").read_text()
    assert "[0013](0013-a-reusable-github-action.md)" in index
    assert "A reusable GitHub Action" in index
