"""Tests for the scanner menu and the ENABLED_SCANNERS setting."""

import pytest

from devsecops_assistant import config, registry


def test_every_scanner_is_described_consistently():
    assert registry.SCANNERS  # the menu is not empty
    for name, info in registry.SCANNERS.items():
        assert name == info.name == name.lower()
        assert info.category in registry.CATEGORIES
        assert info.description and info.report_format


def test_every_built_scanner_is_on_by_default():
    assert registry.parse_enabled(None) == frozenset(
        {"trivy", "gitleaks", "semgrep", "checkov", "zizmor"}
    )


def test_a_chosen_list_is_used_exactly():
    assert registry.parse_enabled("trivy") == frozenset({"trivy"})
    assert registry.parse_enabled(" Trivy , gitleaks ,trivy") == frozenset({"trivy", "gitleaks"})


def test_unknown_scanner_is_rejected_and_the_menu_is_shown():
    with pytest.raises(ValueError) as caught:
        registry.parse_enabled("trivy,snyk")
    message = str(caught.value)
    assert "snyk" in message and "gitleaks" in message


def test_enabling_nothing_is_rejected():
    for value in ("", " ", ",,"):
        with pytest.raises(ValueError):
            registry.parse_enabled(value)


def test_a_very_long_bad_value_is_not_echoed_in_full():
    with pytest.raises(ValueError) as caught:
        registry.parse_enabled("x" * 5000)
    assert len(str(caught.value)) < 400


def test_settings_read_enabled_scanners_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # no .env file here
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path))
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    assert config.load_settings().enabled_scanners == frozenset(
        {"trivy", "gitleaks", "semgrep", "checkov", "zizmor"}
    )
    monkeypatch.setenv("ENABLED_SCANNERS", "gitleaks")
    assert config.load_settings().enabled_scanners == frozenset({"gitleaks"})
    monkeypatch.setenv("ENABLED_SCANNERS", "nonsense")
    with pytest.raises(ValueError):
        config.load_settings()
