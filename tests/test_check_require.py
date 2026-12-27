"""`check --require`: a pipeline that stops running a scanner must not pass.

If the gitleaks step is deleted, no gitleaks report appears. Without --require the
check would still pass on the other reports. With it, a missing report is an error.
"""

import json
import shutil
from pathlib import Path

from devsecops_assistant import check

ROOT = Path(__file__).resolve().parents[1]
CLEAN_TRIVY = {"SchemaVersion": 2, "Results": []}


def folder_with(tmp_path, *samples, renamed=None):
    folder = tmp_path / "reports"
    folder.mkdir()
    for name in samples:
        shutil.copy(ROOT / "sample_reports" / name, folder)
    for new_name, sample in (renamed or {}).items():
        shutil.copy(ROOT / "sample_reports" / sample, folder / new_name)
    return folder


def run(capsys, monkeypatch, *argv, enabled=None):
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    if enabled is not None:
        monkeypatch.setenv("ENABLED_SCANNERS", enabled)
    code = check.main([str(a) for a in argv])
    return code, capsys.readouterr().out


def test_every_required_scanner_present_means_the_normal_verdict(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", "gitleaks-sample.json")
    code, out = run(
        capsys, monkeypatch, folder, "--require", "trivy,gitleaks", "--fail-on", "critical",
        "--allow-secrets",
    )  # fmt: skip
    assert code == 0
    assert out.splitlines()[0] == "RESULT: PASS"


def test_the_findings_still_fail_the_build_when_everything_is_present(
    tmp_path, capsys, monkeypatch
):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", "gitleaks-sample.json")
    assert run(capsys, monkeypatch, folder, "--require", "trivy,gitleaks")[0] == 1


def test_a_missing_required_scanner_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    code, out = run(capsys, monkeypatch, folder, "--require", "trivy,gitleaks")
    assert code == 2
    assert out.splitlines()[0] == "RESULT: ERROR"
    assert "gitleaks" in out and "no report" in out.lower()


def test_a_missing_scanner_is_an_error_even_when_the_other_reports_fail(
    tmp_path, capsys, monkeypatch
):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")  # has a HIGH finding
    assert run(capsys, monkeypatch, folder, "--require", "gitleaks")[0] == 2


def test_a_missing_scanner_is_an_error_even_when_everything_else_is_clean(
    tmp_path, capsys, monkeypatch
):
    folder = tmp_path / "reports"
    folder.mkdir()
    (folder / "clean.json").write_text(json.dumps(CLEAN_TRIVY))
    assert run(capsys, monkeypatch, folder, "--require", "gitleaks")[0] == 2


def test_the_report_file_name_does_not_matter_only_who_made_it(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, renamed={"my-leak-scan.json": "gitleaks-sample.json"})
    code, _ = run(capsys, monkeypatch, folder, "--require", "gitleaks", "--allow-secrets")
    assert code == 0


def test_names_are_not_case_sensitive_and_spaces_are_ignored(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", "gitleaks-sample.json")
    code, _ = run(
        capsys, monkeypatch, folder, "--require", " Trivy , GITLEAKS,trivy",
        "--allow-secrets", "--fail-on", "critical",
    )  # fmt: skip
    assert code == 0


def test_an_unknown_scanner_name_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    code, out = run(capsys, monkeypatch, folder, "--require", "trivy,nonsense")
    assert code == 2
    assert out.splitlines()[0] == "RESULT: ERROR"
    assert "nonsense" in out
    assert "unknown scanner" in out


def test_an_empty_require_list_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    assert run(capsys, monkeypatch, folder, "--require", " , ")[0] == 2


def test_requiring_a_scanner_that_is_switched_off_is_an_error(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    code, out = run(capsys, monkeypatch, folder, "--require", "gitleaks", enabled="trivy")
    assert code == 2
    assert "turned off" in out


def test_the_output_lists_the_required_scanners_only_when_given(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", "gitleaks-sample.json")
    _, with_flag = run(capsys, monkeypatch, folder, "--require", "trivy,gitleaks")
    _, without = run(capsys, monkeypatch, folder)
    assert "Required scanners: gitleaks, trivy." in with_flag
    assert "Required scanners" not in without


def test_the_summary_and_json_record_the_required_scanners(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json", "gitleaks-sample.json")
    summary, out_file = tmp_path / "s.md", tmp_path / "r.json"
    run(
        capsys, monkeypatch, folder, "--require", "trivy,gitleaks",
        "--summary", summary, "--json", out_file,
    )  # fmt: skip
    assert "Required scanners: gitleaks, trivy." in summary.read_text()
    assert json.loads(out_file.read_text())["policy"]["required"] == ["gitleaks", "trivy"]


def test_the_json_has_an_empty_required_list_by_default(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    out_file = tmp_path / "r.json"
    run(capsys, monkeypatch, folder, "--json", out_file)
    assert json.loads(out_file.read_text())["policy"]["required"] == []


def test_a_missing_required_scanner_is_also_in_the_summary_and_json(tmp_path, capsys, monkeypatch):
    folder = folder_with(tmp_path, "trivy-requests-sample.json")
    summary, out_file = tmp_path / "s.md", tmp_path / "r.json"
    run(capsys, monkeypatch, folder, "--require", "gitleaks", "--summary", summary,
        "--json", out_file)  # fmt: skip
    assert summary.read_text().startswith("## Security check: ERROR")
    data = json.loads(out_file.read_text())
    assert data["result"] == "error"
    assert any("gitleaks" in line for line in data["errors"])
