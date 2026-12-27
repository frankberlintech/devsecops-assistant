"""Guards for decision 0012, so the record matches what `check --sarif` really does."""

import re
from pathlib import Path

from devsecops_assistant import check

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adr"


def adr():
    files = sorted(ADR_DIR.glob("0012-*.md"))
    assert len(files) == 1, "expected exactly one docs/adr/0012-*.md"
    return files[0]


def body():
    return adr().read_text()


def test_the_record_has_the_standard_shape():
    text = body()
    assert text.startswith("# 0012. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text


def test_the_file_name_matches_the_title():
    assert adr().name == "0012-sarif-output-for-the-security-tab.md"
    assert "SARIF output for the Security tab" in body().splitlines()[0]


def test_it_names_the_option_and_the_format():
    text = body()
    assert "--sarif FILE" in text
    assert "SARIF 2.1.0" in text


def test_it_says_an_error_writes_no_file_and_why():
    text = body().lower()
    assert "error" in text
    assert "no file" in text or "not written" in text
    assert "fixed" in text  # an empty file would tell GitHub every alert is fixed


def test_it_states_the_limit_and_it_matches_the_code():
    assert f"{check.SARIF_MAX_RESULTS:,}" in body()


def test_it_says_unsafe_paths_are_not_written_as_locations():
    text = body().lower()
    assert "outside the repository" in text
    assert "resultswithoutlocation" in text


def test_it_is_honest_that_the_security_tab_needs_a_public_repository():
    text = body().lower()
    assert "public" in text
    assert "private" in text
    assert "upload" in text


def test_the_index_lists_it():
    index = (ADR_DIR / "README.md").read_text()
    assert "[0012](0012-sarif-output-for-the-security-tab.md)" in index
    assert "SARIF output for the Security tab" in index
