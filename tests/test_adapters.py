"""Adapters turn each scanner's report into the common Finding shape."""

import json
from pathlib import Path

import pytest

from devsecops_assistant import adapters
from devsecops_assistant.registry import SCANNERS
from devsecops_assistant.scanners import common, gitleaks, trivy

ROOT = Path(__file__).resolve().parents[1]
BOTH = frozenset({"trivy", "gitleaks"})
FORBIDDEN = ["FIXTURE-NOT-A-REAL-SECRET", "sample.author@example.com", "Sample Author"]


def sample(name):
    return json.loads((ROOT / "sample_reports" / name).read_text())


def write(tmp_path, data, name="r.json"):
    folder = tmp_path / "reports"
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(json.dumps(data))
    return common.resolve_report(folder.resolve(), name)


def test_every_scanner_on_the_menu_can_be_read_and_the_reverse():
    """A scanner has its own reader, or is read from SARIF by the tool name it carries."""
    own_readers = set(adapters.ADAPTERS) - {"sarif"}
    via_sarif = {name for name, info in SCANNERS.items() if info.sarif_tool_names}
    assert own_readers | via_sarif == set(SCANNERS)
    assert not own_readers & via_sarif
    assert "sarif" in adapters.ADAPTERS


def test_trivy_findings_have_the_common_shape():
    findings = trivy.parse(sample("trivy-sample.json"))
    assert len(findings) == 6
    by_id = {f.id: f for f in findings}
    libssl = by_id["CVE-2099-0001"]
    assert (libssl.scanner, libssl.category, libssl.severity) == (
        "trivy",
        "vulnerability",
        "CRITICAL",
    )
    assert libssl.location == "example/sample-app:latest (debian 12.0)"
    assert libssl.details["package"] == "sample-libssl"
    assert libssl.details["fixed_version"] == "1.0.2" and libssl.fix_available
    assert by_id["CVE-2099-0002"].fix_available is False
    assert by_id["CVE-2099-0002"].details["fixed_version"] is None


def test_trivy_odd_entries_do_not_crash_and_a_bad_shape_is_rejected():
    data = {
        "Results": [
            None,
            {"Target": "x", "Vulnerabilities": None},
            {"Target": "y", "Vulnerabilities": ["bad", None, {"Severity": "WEIRD"}]},
        ]
    }
    findings = trivy.parse(data)
    assert len(findings) == 1 and findings[0].severity == "UNKNOWN"
    with pytest.raises(common.ReportError):
        trivy.parse({"Results": "not a list"})


def test_gitleaks_findings_are_secrets_and_carry_no_secret_values():
    findings = gitleaks.parse(sample("gitleaks-sample.json"))
    assert len(findings) == 3
    first = findings[0]
    assert (first.scanner, first.category, first.severity) == ("gitleaks", "secret", "HIGH")
    assert first.location == "app/config.py:4"
    assert first.details["commit"] == "01234567"
    for finding in findings:
        everything = repr(finding)
        assert not any(bad in everything for bad in FORBIDDEN)


def test_gitleaks_final_guard_blocks_a_secret_hiding_in_a_file_name():
    data = sample("gitleaks-sample.json")
    data[0]["File"] = "configs/" + data[0]["Secret"] + ".py"
    with pytest.raises(common.ReportError):
        gitleaks.parse(data)


def test_the_right_adapter_is_chosen_from_the_report_itself(tmp_path):
    assert adapters.read_findings(write(tmp_path, sample("trivy-sample.json")), BOTH)[0] == "trivy"
    scanner, items = adapters.read_findings(write(tmp_path, sample("gitleaks-sample.json")), BOTH)
    assert scanner == "gitleaks" and len(items) == 3


@pytest.mark.parametrize(
    "data, scanner",
    [
        ([], "gitleaks"),
        (None, "gitleaks"),
        ({"SchemaVersion": 2, "ArtifactName": ".", "Results": []}, "trivy"),
    ],
)
def test_clean_reports_are_recognised_and_empty(tmp_path, data, scanner):
    assert adapters.read_findings(write(tmp_path, data), BOTH) == (scanner, [])


@pytest.mark.parametrize("data", [{}, {"hello": 1}, [1, 2], [{"foo": 1}], "text", 5])
def test_unrecognised_reports_are_rejected_not_reported_clean(tmp_path, data):
    with pytest.raises(common.ReportError):
        adapters.read_findings(write(tmp_path, data), BOTH)


def test_a_report_from_a_disabled_scanner_says_so(tmp_path):
    path = write(tmp_path, sample("trivy-sample.json"))
    with pytest.raises(common.ReportError) as caught:
        adapters.read_findings(path, frozenset({"gitleaks"}))
    assert "trivy" in str(caught.value) and "turned off" in str(caught.value)


def test_invalid_json_is_rejected(tmp_path):
    folder = tmp_path / "reports"
    folder.mkdir()
    (folder / "bad.json").write_text("{nope")
    path = common.resolve_report(folder.resolve(), "bad.json")
    with pytest.raises(common.ReportError):
        adapters.read_findings(path, BOTH)
