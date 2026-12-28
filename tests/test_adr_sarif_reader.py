"""Guards for decision 0014, so the record matches the reader we really ship."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adr"


def adr():
    files = sorted(ADR_DIR.glob("0014-*.md"))
    assert len(files) == 1, "expected exactly one docs/adr/0014-*.md"
    return files[0]


def body():
    return adr().read_text()


def test_the_record_has_the_standard_shape():
    text = body()
    assert text.startswith("# 0014. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text


def test_the_file_name_matches_the_title():
    assert adr().name == "0014-read-sarif-reports.md"
    assert "Read SARIF reports" in body().splitlines()[0]


def test_it_is_listed_in_the_index():
    index = (ADR_DIR / "README.md").read_text()
    assert "[0014](0014-read-sarif-reports.md)" in index
    assert "Read SARIF reports" in index


def test_it_names_the_real_module_and_scanners():
    text = body()
    assert "scanners/sarif.py" in text
    assert (ROOT / "src" / "devsecops_assistant" / "scanners" / "sarif.py").is_file()
    for name in ("Semgrep", "Checkov"):
        assert name in text


def test_it_keeps_the_scanner_list_fixed():
    text = body()
    assert "0003" in text
    assert "tool name" in text.lower()


def test_it_explains_how_a_broken_scan_cannot_pass():
    text = body()
    assert "executionSuccessful" in text
    assert "0006" in text


def test_it_says_what_is_never_copied():
    text = body().lower()
    assert "snippet" in text
    assert "scanner_text" in body() or "untrusted" in text


def test_it_explains_severity_and_suppressions():
    text = body()
    assert "security-severity" in text
    assert "suppress" in text.lower()
    assert "accepted" in text


def test_it_warns_about_our_own_output_in_the_reports_folder():
    assert "outside the reports folder" in body()


def test_it_is_honest_about_what_is_not_covered():
    text = body().lower()
    assert "secret" in text
    assert "codeql" in text
