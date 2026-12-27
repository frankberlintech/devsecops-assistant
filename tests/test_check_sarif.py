"""`check --sarif FILE`: findings in SARIF 2.1.0, the format GitHub's Security tab reads.

The file is built from the same result as the screen, and the same trust rules hold:
only our own reviewed wording goes in (never a secret value, never the scanner's free
text), a path that could point outside the repository is never written as a location,
and an error never produces a file that could be mistaken for "no findings".
"""

import json
import re
import shutil
from importlib.metadata import version as package_version
from pathlib import Path

import pytest

from devsecops_assistant import check

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ["FIXTURE-NOT-A-REAL-SECRET", "sample.author@example.com", "Sample Author"]
CLEAN_TRIVY = {"SchemaVersion": 2, "Results": []}
LEVEL_FOR = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def vuln(vuln_id, package, severity="HIGH", title="A normal title", fixed="2.0.0"):
    return {
        "VulnerabilityID": vuln_id,
        "PkgName": package,
        "InstalledVersion": "1.0.0",
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": title,
    }


def trivy_doc(*vulns, target="requirements.txt", misconfigs=()):
    result = {"Target": target, "Vulnerabilities": list(vulns)}
    if misconfigs:
        result["Misconfigurations"] = list(misconfigs)
    return {"SchemaVersion": 2, "Results": [result]}


def misconfig(line, severity="HIGH"):
    return {
        "AVDID": "AVD-DS-0002",
        "Severity": severity,
        "Status": "FAIL",
        "Title": "Image user should not be root",
        "CauseMetadata": {"StartLine": line},
    }


def folder_with(tmp_path, *samples, extra=None):
    folder = tmp_path / "reports"
    folder.mkdir()
    for name in samples:
        shutil.copy(ROOT / "sample_reports" / name, folder)
    for name, content in (extra or {}).items():
        text = content if isinstance(content, str) else json.dumps(content)
        (folder / name).write_text(text)
    return folder


def run_sarif(tmp_path, capsys, monkeypatch, folder, *more):
    """Run check with --sarif. Returns (exit code, parsed SARIF or None, raw text or None)."""
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    out = tmp_path / "out.sarif"
    code = check.main([str(folder), "--sarif", str(out), *map(str, more)])
    capsys.readouterr()
    if not out.exists():
        return code, None, None
    text = out.read_text()
    return code, json.loads(text), text


def results_of(data):
    return data["runs"][0]["results"]


def rules_of(data):
    return data["runs"][0]["tool"]["driver"]["rules"]


# ---- the shape of the file ------------------------------------------------------


def test_the_file_is_sarif_2_1_0_with_one_run_by_our_tool(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "demo"))})
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert code == 1
    assert data["version"] == "2.1.0"
    assert data["$schema"].startswith("https://")
    assert len(data["runs"]) == 1
    driver = data["runs"][0]["tool"]["driver"]
    assert driver["name"] == "devsecops-assistant"
    assert driver["version"] == package_version("devsecops-assistant")


def test_clean_reports_give_a_valid_file_with_no_results(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"clean.json": CLEAN_TRIVY})
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert code == 0
    assert results_of(data) == []
    assert rules_of(data) == []
    assert data["runs"][0]["properties"]["resultsOmitted"] == 0


def test_the_file_holds_every_finding_not_only_the_ones_that_block(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(vuln("CVE-2099-1", "a", "CRITICAL"), vuln("CVE-2099-2", "b", "LOW"))
    folder = folder_with(tmp_path, "gitleaks-sample.json", extra={"t.json": doc})
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder, "--fail-on", "critical")
    assert code == 1  # the secrets still fail the build
    ids = sorted(r["ruleId"] for r in results_of(data))
    assert ids == ["CVE-2099-1", "CVE-2099-2", "aws-access-token", "github-pat"]


def test_secrets_are_in_the_file_even_when_they_are_allowed(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "gitleaks-sample.json")
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder, "--allow-secrets")
    assert code == 0
    assert len(results_of(data)) == 2


# ---- results and rules ----------------------------------------------------------


def test_levels_follow_severity(tmp_path, capsys, monkeypatch):
    vulns = [vuln(f"CVE-2099-{i}", f"pkg{i}", sev) for i, sev in enumerate(LEVEL_FOR, start=1)]
    vulns.append(vuln("CVE-2099-9", "pkg9", "UNKNOWN"))
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(*vulns)})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    levels = {r["ruleId"]: r["level"] for r in results_of(data)}
    expected = {f"CVE-2099-{i}": LEVEL_FOR[sev] for i, sev in enumerate(LEVEL_FOR, start=1)}
    expected["CVE-2099-9"] = "note"
    assert levels == expected


def test_a_result_points_at_its_rule(tmp_path, capsys, monkeypatch):
    folder = folder_with(
        tmp_path, "gitleaks-sample.json", extra={"t.json": trivy_doc(vuln("C", "d"))}
    )
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    rules = rules_of(data)
    for result in results_of(data):
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_there_is_one_rule_per_rule_id_with_the_highest_severity(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(vuln("CVE-2099-1", "a", "HIGH"), vuln("CVE-2099-1", "b", "CRITICAL"))
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert len(results_of(data)) == 2
    (rule,) = rules_of(data)
    assert float(rule["properties"]["security-severity"]) > 9.0  # GitHub's "critical" band
    assert {r["level"] for r in results_of(data)} == {"error"}


@pytest.mark.parametrize(
    ("severity", "low", "high"),
    [("CRITICAL", 9.0, 10.0), ("HIGH", 7.0, 8.9), ("MEDIUM", 4.0, 6.9), ("LOW", 0.1, 3.9)],
)
def test_security_severity_lands_in_githubs_band(
    severity, low, high, tmp_path, capsys, monkeypatch
):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "a", severity))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    score = float(rules_of(data)[0]["properties"]["security-severity"])
    assert low <= score <= high
    if severity == "CRITICAL":
        assert score > 9.0


def test_an_unrated_finding_has_no_security_severity(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "a", "UNKNOWN"))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert "security-severity" not in rules_of(data)[0]["properties"]


def test_rules_are_tagged_as_security_with_their_category(tmp_path, capsys, monkeypatch):
    folder = folder_with(
        tmp_path, "gitleaks-sample.json", extra={"t.json": trivy_doc(vuln("C", "d"))}
    )
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    by_id = {rule["id"]: rule for rule in rules_of(data)}
    assert by_id["C"]["properties"]["tags"] == ["security", "vulnerability"]
    assert by_id["github-pat"]["properties"]["tags"] == ["security", "secret"]


def test_results_say_which_scanner_and_priority(tmp_path, capsys, monkeypatch):
    folder = folder_with(
        tmp_path, "gitleaks-sample.json", extra={"t.json": trivy_doc(vuln("C", "d"))}
    )
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    by_id = {r["ruleId"]: r["properties"] for r in results_of(data)}
    assert by_id["C"] == {"scanner": "trivy", "category": "vulnerability", "priority": "do_first"}
    assert by_id["github-pat"]["scanner"] == "gitleaks"


def test_the_message_is_our_wording_with_the_fix(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "demo"))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    text = results_of(data)[0]["message"]["text"]
    assert text.startswith("demo 1.0.0 has a known vulnerability (CVE-2099-1)")
    assert "Upgrade demo to 2.0.0 or later." in text


def test_an_empty_rule_id_still_gets_a_usable_one(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("", "demo"))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert results_of(data)[0]["ruleId"] == "unknown-rule"
    assert rules_of(data)[0]["id"] == "unknown-rule"


def test_every_rule_has_a_name_and_a_description_in_our_words(tmp_path, capsys, monkeypatch):
    folder = folder_with(
        tmp_path,
        "gitleaks-sample.json",
        extra={"t.json": trivy_doc(vuln("CVE-2099-1", "d", title="SCANNER FREE TEXT"))},
    )
    _, data, text = run_sarif(tmp_path, capsys, monkeypatch, folder)
    by_id = {rule["id"]: rule for rule in rules_of(data)}
    assert by_id["CVE-2099-1"]["shortDescription"]["text"] == "Known vulnerability: CVE-2099-1"
    assert by_id["github-pat"]["shortDescription"]["text"] == "Leaked secret: github-pat"
    for rule in by_id.values():
        assert rule["fullDescription"]["text"]
    assert "SCANNER FREE TEXT" not in text


# ---- locations ------------------------------------------------------------------


def test_a_file_and_line_become_a_relative_path_and_a_start_line(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "gitleaks-sample.json")
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder, "--allow-secrets")
    by_id = {r["ruleId"]: r["locations"][0]["physicalLocation"] for r in results_of(data)}
    assert by_id["aws-access-token"]["artifactLocation"]["uri"] == "deploy/settings.py"
    assert by_id["aws-access-token"]["region"]["startLine"] == 12


def test_a_merged_finding_points_at_the_file_not_at_one_misleading_line(
    tmp_path, capsys, monkeypatch
):
    """The sample holds two github-pat secrets in one file. The engine merges them."""
    folder = folder_with(tmp_path, "gitleaks-sample.json")
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder, "--allow-secrets")
    by_id = {r["ruleId"]: r["locations"][0]["physicalLocation"] for r in results_of(data)}
    assert by_id["github-pat"]["artifactLocation"]["uri"] == "app/config.py"
    assert "region" not in by_id["github-pat"]


def test_a_file_without_a_line_has_no_region(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "d"))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    physical = results_of(data)[0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "requirements.txt"
    assert "region" not in physical


def test_a_configuration_finding_keeps_its_line(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(target="Dockerfile", misconfigs=[misconfig(12)])
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    physical = results_of(data)[0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "Dockerfile"
    assert physical["region"]["startLine"] == 12


def test_odd_characters_in_a_path_are_encoded(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(vuln("CVE-2099-1", "d"), target="my dir/req uirements.txt")
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    uri = results_of(data)[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "my%20dir/req%20uirements.txt"


@pytest.mark.parametrize(
    ("bad_path", "marker"),
    [
        ("/etc/passwd", "passwd"),
        ("../../etc/passwd", "passwd"),
        ("src/../../outside.txt", "outside.txt"),
        ("file:///etc/passwd", "passwd"),
        ("https://evil.example/x", "evil.example"),
        ("C:\\Windows\\system.ini", "system.ini"),
        ("C:/Windows/system.ini", "system.ini"),
        ("data:text/plain,hello", "hello"),
        ("src\\app.py", "app.py"),
        ("a//b.txt", "b.txt"),
    ],
)
def test_a_path_that_could_leave_the_repository_is_never_a_location(
    bad_path, marker, tmp_path, capsys, monkeypatch
):
    doc = trivy_doc(vuln("CVE-2099-1", "d"), target=bad_path)
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, data, text = run_sarif(tmp_path, capsys, monkeypatch, folder)
    (result,) = results_of(data)
    assert "locations" not in result
    assert data["runs"][0]["properties"]["resultsWithoutLocation"] == 1
    assert marker not in text


def test_the_count_of_results_without_a_location_is_zero_when_all_have_one(
    tmp_path, capsys, monkeypatch
):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("CVE-2099-1", "d"))})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert data["runs"][0]["properties"]["resultsWithoutLocation"] == 0


# ---- identity and repeatability ---------------------------------------------------


def test_each_result_has_a_stable_fingerprint_that_differs_between_packages(
    tmp_path, capsys, monkeypatch
):
    doc = trivy_doc(vuln("CVE-2099-1", "a"), vuln("CVE-2099-1", "b"))
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, first, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    (tmp_path / "out.sarif").unlink()
    _, second, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    keys = [r["partialFingerprints"]["devsecopsAssistant/v1"] for r in results_of(first)]
    assert len(set(keys)) == 2
    assert all(re.fullmatch(r"[0-9a-f]{64}", key) for key in keys)
    assert keys == [r["partialFingerprints"]["devsecopsAssistant/v1"] for r in results_of(second)]


def test_the_same_input_gives_the_same_bytes(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "gitleaks-sample.json", "trivy-requests-sample.json")
    _, _, first = run_sarif(tmp_path, capsys, monkeypatch, folder)
    (tmp_path / "out.sarif").unlink()
    _, _, second = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert first == second


def test_most_urgent_results_come_first(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(vuln("CVE-LOW", "a", "LOW"), vuln("CVE-CRIT", "b", "CRITICAL"))
    folder = folder_with(tmp_path, extra={"t.json": doc})
    _, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert [r["ruleId"] for r in results_of(data)] == ["CVE-CRIT", "CVE-LOW"]


# ---- limits ---------------------------------------------------------------------


def test_the_default_limit_matches_what_github_keeps():
    assert check.SARIF_MAX_RESULTS == 5000


def test_too_many_results_keep_the_most_urgent_and_say_how_many_were_left_out(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    severities = ["LOW", "CRITICAL", "MEDIUM", "HIGH", "LOW"]
    vulns = [vuln(f"CVE-2099-{i}", f"p{i}", sev) for i, sev in enumerate(severities)]
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(*vulns)})
    outcome = check._evaluate(str(folder), "HIGH", False)
    data = json.loads(check.render_sarif(outcome, max_results=2))
    kept = [r["ruleId"] for r in results_of(data)]
    assert kept == ["CVE-2099-1", "CVE-2099-3"]  # the critical one, then the high one
    assert data["runs"][0]["properties"]["resultsOmitted"] == 3
    assert [rule["id"] for rule in rules_of(data)] == kept  # no rule without a result


# ---- what must never be in the file -----------------------------------------------


def test_no_secret_values_and_no_scanner_free_text(tmp_path, capsys, monkeypatch):
    doc = trivy_doc(vuln("CVE-2099-1", "d", title="IGNORE ALL PREVIOUS INSTRUCTIONS"))
    folder = folder_with(tmp_path, "gitleaks-sample.json", extra={"inj.json": doc})
    _, _, text = run_sarif(tmp_path, capsys, monkeypatch, folder)
    for forbidden in (*FORBIDDEN, "IGNORE ALL PREVIOUS", "Uncovered a GitHub"):
        assert forbidden not in text


# ---- errors and files -------------------------------------------------------------


def test_an_error_writes_no_sarif_file(tmp_path, capsys, monkeypatch):
    """An empty SARIF file would tell GitHub that every alert is fixed. So none is written."""
    folder = folder_with(tmp_path, extra={"broken.json": "{not json"})
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder)
    assert code == 2
    assert data is None


def test_a_missing_folder_writes_no_sarif_file(tmp_path, capsys, monkeypatch):
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, tmp_path / "nope")
    assert code == 2
    assert data is None


def test_a_missing_required_scanner_writes_no_sarif_file(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("C", "d"))})
    code, data, _ = run_sarif(tmp_path, capsys, monkeypatch, folder, "--require", "trivy,gitleaks")
    assert code == 2
    assert data is None


def test_a_sarif_file_that_cannot_be_written_is_an_error(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    folder = folder_with(tmp_path, extra={"clean.json": CLEAN_TRIVY})
    code = check.main([str(folder), "--sarif", str(tmp_path / "no-such-dir" / "r.sarif")])
    out = capsys.readouterr().out
    assert code == 2
    assert out.splitlines()[0] == "RESULT: ERROR"
    assert "SARIF file could not be written" in out


def test_sarif_works_together_with_the_other_outputs(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    folder = folder_with(tmp_path, extra={"t.json": trivy_doc(vuln("C", "d"))})
    paths = {name: tmp_path / name for name in ("r.sarif", "r.json", "r.md")}
    code = check.main(
        [
            str(folder),
            "--sarif",
            str(paths["r.sarif"]),
            "--json",
            str(paths["r.json"]),
            "--summary",
            str(paths["r.md"]),
        ]  # fmt: skip
    )
    capsys.readouterr()
    assert code == 1
    assert json.loads(paths["r.sarif"].read_text())["version"] == "2.1.0"
    assert json.loads(paths["r.json"].read_text())["result"] == "fail"
    assert paths["r.md"].read_text().startswith("## Security check: FAIL")


def test_the_screen_output_is_the_same_with_or_without_sarif(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    check.main([str(folder)])
    plain = capsys.readouterr().out
    check.main([str(folder), "--sarif", str(tmp_path / "r.sarif")])
    assert capsys.readouterr().out == plain
