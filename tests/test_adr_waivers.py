"""Guards for decision 0015, so the record matches the waiver rules we really ship."""

import re
from pathlib import Path

from devsecops_assistant import waivers

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR = ROOT / "docs" / "adr"


def adr():
    files = sorted(ADR_DIR.glob("0015-*.md"))
    assert len(files) == 1, "expected exactly one docs/adr/0015-*.md"
    return files[0]


def body():
    return adr().read_text()


def test_the_record_has_the_standard_shape():
    text = body()
    assert text.startswith("# 0015. ")
    assert "- Status: Accepted" in text
    assert re.search(r"- Date: \d{4}-\d{2}-\d{2}", text)
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text


def test_the_file_name_matches_the_title():
    assert adr().name == "0015-accept-known-findings.md"
    assert "Accept known findings" in body().splitlines()[0]


def test_it_is_listed_in_the_index():
    index = (ADR_DIR / "README.md").read_text()
    assert "[0015](0015-accept-known-findings.md)" in index


def test_the_numbers_in_the_record_match_the_code():
    text = body()
    assert f"{waivers.MAX_WINDOW_DAYS} days" in text
    assert f"{waivers.MAX_CRITICAL_WINDOW_DAYS} days" in text
    assert f"{waivers.WARN_DAYS} days" in text
    assert f"{waivers.MAX_FILE_BYTES // 1024} KB" in text
    assert f"{waivers.MAX_WAIVERS} waivers" in text


def test_every_waiver_key_is_in_the_record():
    text = body()
    for key in sorted(waivers._ALLOWED_KEYS):
        assert re.search(rf"(?m)^{key}\s*=", text), key


def test_it_states_the_hard_rules():
    text = body().lower()
    assert "secret can never be waived" in text
    assert "expired" in text and "counts again" in text or "count again" in text
    assert "never hidden" in text
    assert "--strict-suppressions" in text and "--waivers" in text


def test_it_refers_to_the_decisions_it_relies_on():
    text = body()
    for number in ("0004", "0006", "0014"):
        assert number in text


def test_it_does_not_claim_what_is_not_built():
    text = body().lower()
    assert "not done in this step" in text
    for later in ("baseline", "security tab", "package-level"):
        assert later in text
