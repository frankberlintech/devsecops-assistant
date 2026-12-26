"""Tests for suggested_upgrades: the version math is done in code, never by the model."""

import json
from pathlib import Path

import pytest

from devsecops_assistant.scanners import common, trivy

ROOT = Path(__file__).resolve().parents[1]


def vuln(vuln_id, severity, pkg, installed, fixed):
    return {
        "VulnerabilityID": vuln_id,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": "t",
    }


@pytest.fixture
def folder(tmp_path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    return reports_dir.resolve()


def upgrades(folder, vulns, *, min_severity="LOW", limit=10, target="requirements.txt"):
    report = {"Results": [{"Target": target, "Vulnerabilities": vulns}]}
    (folder / "r.json").write_text(json.dumps(report))
    path = common.resolve_report(folder, "r.json")
    result = trivy.summarize_vulnerabilities(path, min_severity=min_severity, limit=limit)
    return result["suggested_upgrades"]


def test_one_upgrade_fixes_all_five_requests_findings(tmp_path):
    folder = tmp_path / "reports"
    folder.mkdir()
    (folder / "r.json").write_text(
        (ROOT / "sample_reports" / "trivy-requests-sample.json").read_text()
    )
    path = common.resolve_report(folder.resolve(), "r.json")
    result = trivy.summarize_vulnerabilities(path, min_severity="HIGH", limit=10)

    # Only one finding passes the HIGH filter, but the upgrade covers all five.
    assert result["returned"] == 1
    [upgrade] = result["suggested_upgrades"]
    assert upgrade["package"] == "requests"
    assert upgrade["installed_version"] == "2.19.0"
    assert upgrade["suggested_version"] == "2.33.0"
    assert upgrade["status"] == "ok"
    assert upgrade["major_version_change"] is False
    assert len(upgrade["fixes"]) == 5
    assert upgrade["fixes"][0] == {"id": "CVE-2018-18074", "severity": "HIGH"}
    assert upgrade["unfixed"] == []


def test_versions_compare_as_numbers_not_text(folder):
    # As text "2.9.0" > "2.10.0". As versions, 2.10.0 is newer.
    [upgrade] = upgrades(
        folder,
        [
            vuln("CVE-1", "HIGH", "lib", "2.0.0", "2.9.0"),
            vuln("CVE-2", "HIGH", "lib", "2.0.0", "2.10.0"),
        ],
    )
    assert upgrade["suggested_version"] == "2.10.0"


def test_a_finding_with_no_fix_is_listed_as_unfixed(folder):
    [upgrade] = upgrades(
        folder,
        [
            vuln("CVE-1", "HIGH", "lib", "1.0.0", "1.2.0"),
            vuln("CVE-2", "CRITICAL", "lib", "1.0.0", ""),
        ],
    )
    assert upgrade["suggested_version"] == "1.2.0"
    assert upgrade["status"] == "ok"
    assert upgrade["unfixed"] == ["CVE-2"]
    assert [f["id"] for f in upgrade["fixes"]] == ["CVE-1"]


def test_package_with_no_fixes_at_all(folder):
    [upgrade] = upgrades(folder, [vuln("CVE-1", "HIGH", "lib", "1.0.0", "")])
    assert upgrade["suggested_version"] is None
    assert upgrade["status"] == "no_fix_available"
    assert upgrade["unfixed"] == ["CVE-1"]


@pytest.mark.parametrize("fixed", ["1.2.3-beta.1", "2.7.1-1+deb12u1", "1:2.3", "latest", "1.2.x"])
def test_versions_we_cannot_compare_need_a_manual_check(folder, fixed):
    [upgrade] = upgrades(folder, [vuln("CVE-1", "HIGH", "lib", "1.0.0", fixed)])
    assert upgrade["suggested_version"] is None
    assert upgrade["status"] == "manual_check"


def test_comma_list_picks_the_nearest_fix_on_the_same_branch(folder):
    [upgrade] = upgrades(folder, [vuln("CVE-1", "HIGH", "lib", "1.0.0", "1.2.3, 2.0.1")])
    assert upgrade["suggested_version"] == "1.2.3"


def test_crossing_a_major_version_is_flagged(folder):
    [upgrade] = upgrades(folder, [vuln("CVE-1", "HIGH", "lib", "1.9.0", "2.0.0")])
    assert upgrade["suggested_version"] == "2.0.0"
    assert upgrade["major_version_change"] is True


def test_upgrades_are_computed_from_all_findings_not_only_the_filtered_ones(folder):
    result = upgrades(
        folder, [vuln("CVE-1", "LOW", "lib", "1.0.0", "1.1.0")], min_severity="CRITICAL"
    )
    assert result[0]["suggested_version"] == "1.1.0"


def test_different_installed_versions_are_separate_entries(folder):
    result = upgrades(
        folder,
        [
            vuln("CVE-1", "HIGH", "lib", "1.0.0", "1.5.0"),
            vuln("CVE-2", "HIGH", "lib", "2.0.0", "2.5.0"),
        ],
    )
    assert sorted((u["installed_version"], u["suggested_version"]) for u in result) == [
        ("1.0.0", "1.5.0"),
        ("2.0.0", "2.5.0"),
    ]


def test_most_severe_packages_come_first_and_limit_applies(folder):
    result = upgrades(
        folder,
        [
            vuln("CVE-1", "LOW", "aaa", "1.0.0", "1.1.0"),
            vuln("CVE-2", "CRITICAL", "zzz", "1.0.0", "1.1.0"),
            vuln("CVE-3", "HIGH", "mmm", "1.0.0", "1.1.0"),
        ],
        limit=2,
    )
    assert [u["package"] for u in result] == ["zzz", "mmm"]


def test_no_findings_means_no_upgrades(folder):
    assert upgrades(folder, []) == []
