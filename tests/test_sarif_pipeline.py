"""SARIF reports inside the pipeline check, the registry and the MCP server."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from devsecops_assistant import adapters, check, registry
from devsecops_assistant.scanners import common
from test_server_findings import body, session_calls

ROOT = Path(__file__).resolve().parents[1]
ALL = frozenset({"trivy", "gitleaks", "semgrep", "checkov", "zizmor"})
CLEAN_SEMGREP = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": []}],
            "results": [],
        }
    ],
}
CLEAN_CHECKOV = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "Checkov", "version": "3.4.18"}}, "results": []}],
}


def folder_with(tmp_path, *samples, extra=None):
    folder = tmp_path / "reports"
    folder.mkdir()
    for name in samples:
        shutil.copy(ROOT / "sample_reports" / name, folder)
    for name, content in (extra or {}).items():
        (folder / name).write_text(content if isinstance(content, str) else json.dumps(content))
    return folder


def run(capsys, monkeypatch, *argv, enabled=None):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    if enabled is not None:
        monkeypatch.setenv("ENABLED_SCANNERS", enabled)
    code = check.main([str(a) for a in argv])
    return code, capsys.readouterr().out


# ---------- the registry ----------


def test_semgrep_and_checkov_are_on_the_menu_and_on_by_default():
    assert registry.SCANNERS["semgrep"].category == "code_issue"
    assert registry.SCANNERS["checkov"].category == "misconfiguration"
    assert registry.parse_enabled(None) == ALL
    assert "SARIF" in registry.SCANNERS["semgrep"].report_format
    assert "SARIF" in registry.SCANNERS["checkov"].report_format


def test_json_scanners_have_no_sarif_names_and_sarif_scanners_have_some():
    assert registry.SCANNERS["trivy"].sarif_tool_names == ()
    assert registry.SCANNERS["gitleaks"].sarif_tool_names == ()
    assert "semgrep" in registry.SCANNERS["semgrep"].sarif_tool_names
    assert "checkov" in registry.SCANNERS["checkov"].sarif_tool_names


def test_no_two_scanners_claim_the_same_tool_name():
    claimed = [n for info in registry.SCANNERS.values() for n in info.sarif_tool_names]
    assert len(claimed) == len(set(claimed))
    assert all(n == n.lower() and n == n.strip() for n in claimed)


def test_the_assistants_own_name_can_never_be_claimed_by_a_scanner():
    claimed = {n for info in registry.SCANNERS.values() for n in info.sarif_tool_names}
    assert not any("devsecops" in n for n in claimed)


# ---------- the adapter layer ----------


def test_one_reader_serves_every_sarif_scanner(tmp_path):
    folder = folder_with(tmp_path, "semgrep-sample.sarif", "checkov-sample.sarif")
    semgrep, items = adapters.read_findings(folder / "semgrep-sample.sarif", ALL)
    assert semgrep == "semgrep" and len(items) == 2
    checkov, items = adapters.read_findings(folder / "checkov-sample.sarif", ALL)
    assert checkov == "checkov" and len(items) == 11


def test_a_scanner_that_is_switched_off_is_refused_by_name(tmp_path):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    with pytest.raises(common.ReportError, match="semgrep, which is turned off"):
        adapters.read_findings(folder / "semgrep-sample.sarif", frozenset({"trivy", "gitleaks"}))


def test_json_reports_still_go_to_their_own_readers(tmp_path):
    folder = folder_with(tmp_path, "trivy-sample.json", "gitleaks-sample.json")
    assert adapters.read_findings(folder / "trivy-sample.json", ALL)[0] == "trivy"
    assert adapters.read_findings(folder / "gitleaks-sample.json", ALL)[0] == "gitleaks"


# ---------- file names ----------


def test_a_sarif_file_name_is_accepted_and_listed(tmp_path):
    folder = folder_with(tmp_path, "semgrep-sample.sarif", "trivy-sample.json")
    resolved = folder.resolve()
    assert common.resolve_report(resolved, "semgrep-sample.sarif").name == "semgrep-sample.sarif"
    assert common.list_report_names(resolved) == ["semgrep-sample.sarif", "trivy-sample.json"]


@pytest.mark.parametrize(
    "name",
    [
        "../x.sarif",
        ".hidden.sarif",
        "a/b.sarif",
        "x.sarif.txt",
        "x.sarif/",
        "x..sarif",
        "x.sarif\n",
        ".sarif",
        "x.SARIF",
    ],
)
def test_odd_sarif_names_are_refused(tmp_path, name):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    with pytest.raises(common.ReportError):
        common.resolve_report(folder.resolve(), name)


def test_a_sarif_symlink_that_leaves_the_folder_is_refused(tmp_path):
    outside = tmp_path / "outside.sarif"
    shutil.copy(ROOT / "sample_reports" / "semgrep-sample.sarif", outside)
    folder = folder_with(tmp_path)
    (folder / "link.sarif").symlink_to(outside)
    with pytest.raises(common.ReportError):
        common.resolve_report(folder.resolve(), "link.sarif")
    assert "link.sarif" not in common.list_report_names(folder.resolve())


# ---------- the check command ----------


def test_semgrep_findings_fail_the_build_like_any_other(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    code, out = run(capsys, monkeypatch, folder)
    assert code == 1
    assert out.startswith("RESULT: FAIL")
    assert "Reports checked: 1. Blocking findings: 1." in out  # the warning does not block
    assert "semgrep-sample.sarif (semgrep)" in out
    assert "src/app.py:5" in out


def test_the_failure_limit_applies_to_sarif_findings(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif", "checkov-sample.sarif")
    code, out = run(capsys, monkeypatch, folder, "--fail-on", "critical")
    assert code == 0 and out.startswith("RESULT: PASS")
    code, out = run(capsys, monkeypatch, folder, "--fail-on", "medium")
    assert code == 1 and "Blocking findings: 13." in out


def test_clean_sarif_reports_pass(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"s.sarif": CLEAN_SEMGREP, "c.sarif": CLEAN_CHECKOV})
    code, out = run(capsys, monkeypatch, folder, "--require", "semgrep,checkov")
    assert code == 0
    assert out.startswith("RESULT: PASS")
    assert "Required scanners: checkov, semgrep." in out


def test_a_folder_with_only_a_sarif_file_is_found(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, extra={"only.sarif": CLEAN_SEMGREP})
    code, out = run(capsys, monkeypatch, folder)
    assert code == 0 and "Reports checked: 1." in out


def test_the_empty_folder_message_names_both_kinds(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path)
    code, out = run(capsys, monkeypatch, folder)
    assert code == 2
    assert "No reports (.json or .sarif files) found in the folder." in out


def test_require_now_accepts_semgrep_and_checkov(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    code, out = run(capsys, monkeypatch, folder, "--require", "trivy,semgrep")
    assert code == 2  # valid name, but no Semgrep report in the folder
    assert "Required scanner semgrep has no report in the folder." in out
    assert "unknown scanner" not in out


def test_require_still_rejects_a_name_that_is_not_on_the_list(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    code, out = run(capsys, monkeypatch, folder, "--require", "snyk")
    assert code == 2
    assert "unknown scanner(s): snyk" in out
    assert "checkov, gitleaks, semgrep, trivy" in out


def test_a_required_sarif_scanner_that_is_switched_off_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    code, out = run(capsys, monkeypatch, folder, "--require", "semgrep", enabled="trivy,gitleaks")
    assert code == 2
    assert "Required scanner semgrep is turned off." in out


def test_a_report_from_a_switched_off_scanner_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif", "trivy-sample.json")
    code, out = run(capsys, monkeypatch, folder, enabled="trivy,gitleaks")
    assert code == 2
    assert "semgrep, which is turned off" in out


def test_a_scan_that_did_not_finish_never_passes(tmp_path, capsys, monkeypatch):
    broken = json.loads(json.dumps(CLEAN_SEMGREP))
    broken["runs"][0]["invocations"] = [{"executionSuccessful": False}]
    folder = folder_with(tmp_path, extra={"broken.sarif": broken})
    code, out = run(capsys, monkeypatch, folder)
    assert code == 2
    assert out.startswith("RESULT: ERROR")
    assert "did not finish" in out


def test_a_tool_we_do_not_know_never_passes(tmp_path, capsys, monkeypatch):
    unknown = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Mystery"}}, "results": []}],
    }
    folder = folder_with(tmp_path, extra={"mystery.sarif": unknown})
    code, out = run(capsys, monkeypatch, folder)
    assert code == 2 and "Mystery" in out and "not on the scanner list" in out


def test_one_bad_sarif_file_makes_the_whole_check_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", extra={"bad.sarif": "{not json"})
    code, out = run(capsys, monkeypatch, folder, "--fail-on", "critical")
    assert code == 2 and "bad.sarif" in out


def test_our_own_sarif_output_in_the_reports_folder_is_an_error_not_a_pass(
    tmp_path, capsys, monkeypatch
):
    folder = folder_with(tmp_path, "trivy-sample.json")
    out_file = folder / "assistant.sarif"
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    assert check.main([str(folder), "--sarif", str(out_file)]) == 1
    capsys.readouterr()
    code, out = run(capsys, monkeypatch, folder)
    assert code == 2
    assert "its own output" in out and "outside the reports folder" in out


def test_semgrep_findings_travel_into_our_own_sarif_and_json(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    sarif_out, json_out = tmp_path / "o.sarif", tmp_path / "o.json"
    run(capsys, monkeypatch, folder, "--sarif", sarif_out, "--json", json_out)
    produced = json.loads(sarif_out.read_text())
    results = produced["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {"demo.eval-use", "demo.shell-true"}
    located = [r for r in results if r.get("locations")]
    assert located, "a path inside the repository should still become a location"
    summary = json.loads(json_out.read_text())
    assert "semgrep" in json.dumps(summary)


def test_the_whole_sample_folder_reads_and_fails(tmp_path, capsys, monkeypatch):
    code, out = run(capsys, monkeypatch, ROOT / "sample_reports")
    assert code == 1
    assert "Reports checked: 6." in out
    assert "semgrep-sample.sarif (semgrep)" in out
    assert "checkov-sample.sarif (checkov)" in out


def test_advice_for_a_code_issue_is_our_own_wording(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "semgrep-sample.sarif")
    _, out = run(capsys, monkeypatch, folder)
    assert "Review and fix demo.eval-use in src/app.py:5." in out


# ---------- the MCP server ----------


def test_the_server_lists_and_explains_sarif_reports(tmp_path):
    extra = {
        name: json.loads((ROOT / "sample_reports" / name).read_text())
        for name in ("semgrep-sample.sarif", "checkov-sample.sarif")
    }
    (listing, scanners, found, refused), _ = asyncio.run(
        session_calls(
            tmp_path,
            [
                ("list_reports", {}),
                ("list_scanners", {}),
                ("get_findings", {"report_name": "semgrep-sample.sarif", "detail": "summary"}),
                ("get_findings", {"report_name": "../semgrep-sample.sarif"}),
            ],
            extra_reports=extra,
        )
    )
    names = json.dumps(body(listing))
    assert "semgrep-sample.sarif" in names and "checkov-sample.sarif" in names
    listed = {s["name"]: s for s in body(scanners)["scanners"]}
    assert listed["semgrep"]["enabled"] is True and listed["checkov"]["enabled"] is True
    payload = body(found)
    assert payload["scanner"] == "semgrep"
    assert {f["id"] for f in payload["findings"]} == {"demo.eval-use", "demo.shell-true"}
    assert refused.isError or "Invalid report name" in json.dumps(body(refused))


def test_the_server_refuses_a_sarif_report_when_semgrep_is_off(tmp_path):
    extra = {"s.sarif": json.loads((ROOT / "sample_reports" / "semgrep-sample.sarif").read_text())}
    (refused,), _ = asyncio.run(
        session_calls(
            tmp_path, [("get_findings", {"report_name": "s.sarif"})],
            enabled="trivy,gitleaks", extra_reports=extra,
        )
    )  # fmt: skip
    assert "turned off" in json.dumps(refused.model_dump())


# ---------- the places people read about it ----------


def test_the_action_and_its_page_say_that_sarif_reports_are_read():
    assert ".sarif" in (ROOT / "action.yml").read_text()
    page = (ROOT / "docs" / "github-action.md").read_text()
    assert ".sarif" in page and "Semgrep" in page and "Checkov" in page
