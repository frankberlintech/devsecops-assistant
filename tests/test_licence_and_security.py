"""The licence and the security policy: the first things a company or a reporter looks for."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LICENCE = ROOT / "LICENSE"
POLICY = ROOT / "SECURITY.md"


def licence():
    return LICENCE.read_text(encoding="utf-8")


def policy():
    return POLICY.read_text(encoding="utf-8")


# ---------- LICENSE ----------


def test_the_licence_is_the_full_apache_2_text():
    text = licence()
    assert "Apache License" in text.strip().splitlines()[0]
    assert "Version 2.0, January 2004" in text
    assert "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" in text
    assert "END OF TERMS AND CONDITIONS" in text
    assert "APPENDIX: How to apply the Apache License to your work." in text


def test_the_licence_has_every_numbered_section():
    text = licence()
    for number, title in enumerate(
        [
            "Definitions.",
            "Grant of Copyright License.",
            "Grant of Patent License.",
            "Redistribution.",
            "Submission of Contributions.",
            "Trademarks.",
            "Disclaimer of Warranty.",
            "Limitation of Liability.",
            "Accepting Warranty or Additional Liability.",
        ],
        start=1,
    ):
        assert re.search(rf"(?m)^\s*{number}\. {re.escape(title)}", text), title


def test_the_licence_text_is_complete_and_unaltered_in_size():
    lines = licence().splitlines()
    assert 195 <= len(lines) <= 210


def test_the_licence_has_no_trailing_spaces_or_tabs():
    for number, line in enumerate(licence().splitlines(), start=1):
        assert line == line.rstrip(), f"LICENSE:{number}"


def test_the_licence_is_not_mixed_with_other_licences():
    text = licence().lower()
    for other in ("mit license", "gnu general public", "bsd"):
        assert other not in text


# ---------- SECURITY.md ----------


def test_the_policy_says_how_to_report_privately():
    text = policy()
    assert text.startswith("# Security policy")
    assert "Report a vulnerability" in text
    assert "private" in text.lower()
    assert "do not open a public issue" in text.lower()


def test_the_policy_tells_people_never_to_send_real_secrets():
    text = policy().lower()
    assert "never paste a real secret" in text
    assert "revoke" in text


def test_the_policy_names_what_counts_and_what_to_expect():
    text = policy()
    for heading in ("## What counts", "## What to expect", "## Supported versions"):
        assert heading in text
    assert "no formal service level" in text.lower()


def test_the_policy_covers_this_tools_own_risks():
    text = policy().lower()
    for risk in ("outside the reports folder", "prompt injection", "secret value", "pass"):
        assert risk in text


def test_the_policy_gives_no_personal_email_address():
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", policy())


def test_the_policy_links_exist():
    for target in re.findall(r"\]\(([^)#]+)\)", policy()):
        assert (ROOT / target).exists(), target


# ---------- the record and the index ----------


def adr():
    files = sorted((ROOT / "docs" / "adr").glob("0016-*.md"))
    assert len(files) == 1
    return files[0]


def test_the_decision_record_has_the_standard_shape():
    text = adr().read_text()
    assert text.startswith("# 0016. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text
    assert "Apache License 2.0" in text and "LICENSE" in text


def test_the_decision_is_listed_in_the_index():
    index = (ROOT / "docs" / "adr" / "README.md").read_text()
    assert "[0016](0016-apache-2-licence.md)" in index


def test_the_readme_gives_the_copyright_holder():
    readme = (ROOT / "README.md").read_text()
    assert "Copyright 2026 Nwaeke Frank" in readme
