"""The waiver guide must describe the rules we really enforce."""

import re
from pathlib import Path

import pytest

from devsecops_assistant import check, waivers

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "waivers.md"


def text():
    return GUIDE.read_text()


def test_the_guide_exists_and_is_linked_from_the_readme_and_action_guide():
    assert GUIDE.is_file()
    assert "docs/waivers.md" in (ROOT / "README.md").read_text()
    assert "waivers.md" in (ROOT / "docs" / "github-action.md").read_text()
    assert "(adr/0015-accept-known-findings.md)" in text()


def test_every_waiver_key_is_documented():
    for key in sorted(waivers._ALLOWED_KEYS):
        assert f"`{key}`" in text(), key


def test_the_example_in_the_guide_is_a_valid_waiver_file(tmp_path, monkeypatch):
    block = re.search(r"```toml\n(.*?)```", text(), re.S)
    assert block
    path = tmp_path / "w.toml"
    path.write_text(block.group(1))
    monkeypatch.setattr(waivers, "today", lambda: waivers.date(2026, 12, 30))
    (waiver,) = waivers.load_waivers(str(path))
    assert waiver.scanner == "semgrep" and waiver.path == "src/app.py"


def test_the_numbers_in_the_guide_match_the_code():
    guide = text()
    assert f"at most {waivers.MAX_WINDOW_DAYS} days" in guide
    assert f"{waivers.MAX_CRITICAL_WINDOW_DAYS} days or less" in guide
    assert f"within {waivers.WARN_DAYS} days" in guide
    assert f"{waivers.REASON_MIN} to {waivers.REASON_MAX}" in guide
    assert f"up to {waivers.OWNER_MAX} characters" in guide


def test_the_flags_in_the_guide_exist_in_the_command(capsys):
    with pytest.raises(SystemExit):
        check.main(["--help"])
    help_text = capsys.readouterr().out
    for flag in ("--waivers", "--strict-suppressions"):
        assert flag in help_text
        assert flag in text() or flag in (ROOT / "README.md").read_text()


def test_the_guide_names_the_real_limits():
    guide = text().lower()
    assert "secrets cannot be waived" in guide
    assert "codeowners" in guide
    assert ".trivyignore" in guide
