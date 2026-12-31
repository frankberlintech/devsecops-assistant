"""The adoption kit: what a team needs to start using the Action in minutes.

A real AI reading our README for another project could not tell which scanner names
`require:` accepts, which commands make the reports, or whether its own Python version
mattered. These tests keep the answers in the documents true: the scanner table is
checked against the real scanner list, and the copy-paste job is audited by the real
zizmor, like any workflow this project ships.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from devsecops_assistant import registry
from devsecops_assistant.scanners import sarif

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
DOC = ROOT / "docs" / "github-action.md"
EXAMPLE = ROOT / "docs" / "examples" / "review-job.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"

NAMES = {
    "trivy": "Trivy",
    "gitleaks": "gitleaks",
    "semgrep": "Semgrep",
    "checkov": "Checkov",
    "zizmor": "zizmor",
}


def section(text, heading):
    match = re.search(rf"(?ms)^## {re.escape(heading)}\s*$(.*?)(?=^## |\Z)", text)
    assert match, f"missing section: {heading}"
    return match.group(1)


def table_rows(text):
    rows = []
    for line in text.splitlines():
        if line.startswith("|") and not re.match(r"\|[\s:|-]+\|?$", line):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows[1:]  # drop the header


def action_input(name):
    text = ACTION.read_text()
    match = re.search(rf"(?ms)^  {re.escape(name)}:\s*$(.*?)(?=^  [a-z-]+:\s*$|^runs:)", text)
    assert match, name
    return match.group(1)


# ---------- action.yml tells the truth ----------


def test_the_registry_still_has_the_five_scanners_this_kit_documents():
    assert set(registry.SCANNERS) == set(NAMES)


def test_the_action_description_names_every_scanner_it_reads():
    head = ACTION.read_text().split("inputs:", 1)[0].lower()
    for key, display in NAMES.items():
        assert display.lower() in head, key
    assert "trivy and gitleaks json files" not in head


def test_the_require_input_lists_exactly_the_names_it_accepts():
    text = " ".join(action_input("require").split())
    match = re.search(r"Allowed names: ([a-z, ]+)\.", text)
    assert match, text
    assert {n.strip() for n in match.group(1).split(",")} == set(registry.SCANNERS)


def test_the_reports_input_says_which_file_types_are_read():
    text = action_input("reports")
    assert ".json" in text and ".sarif" in text


# ---------- the scanner table ----------

TABLE = "The scanners and how to run each one"


def rows():
    return {row[0].strip("`"): row for row in table_rows(section(DOC.read_text(), TABLE))}


def test_the_table_has_one_row_for_every_scanner_and_no_other():
    assert set(rows()) == set(registry.SCANNERS)


def test_the_table_gives_the_right_file_type_for_each_scanner():
    for key, row in rows().items():
        info = registry.SCANNERS[key]
        expected = ".sarif" if info.sarif_tool_names else ".json"
        assert expected in row[1], f"{key}: expected {expected} in {row[1]!r}"


COMMAND_PARTS = {
    "trivy": ("trivy fs", "--format json", "trivy.json"),
    "gitleaks": (
        "gitleaks git",
        "--report-format json",
        "--redact",
        "--exit-code 0",
        "gitleaks.json",
    ),
    "semgrep": ("semgrep scan", "--sarif", "--metrics off", "semgrep.sarif"),
    "checkov": ("checkov", "-o sarif", "--output-file-path", "--soft-fail"),
    "zizmor": ("zizmor", "--offline", "--format sarif", "zizmor.sarif"),
}


@pytest.mark.parametrize("key", sorted(COMMAND_PARTS))
def test_the_table_gives_the_proven_command_for_each_scanner(key):
    command = rows()[key][3]
    for part in COMMAND_PARTS[key]:
        assert part in command, f"{key}: '{part}' is missing from {command!r}"


def test_the_table_explains_that_a_scanner_must_not_decide_the_result():
    text = section(DOC.read_text(), TABLE)
    assert "exit code" in text.lower()
    assert "`check` decides" in text or "check decides" in text


def test_the_table_says_what_checkov_names_its_report():
    text = section(DOC.read_text(), TABLE)
    assert "results_sarif.sarif" in text


# ---------- the questions teams ask ----------

FAQ = "Questions teams ask"


def test_the_faq_answers_the_python_question():
    text = section(DOC.read_text(), FAQ)
    assert "uv provides Python 3.13" in text
    assert "your project's Python" in text
    assert "does not matter" in text


def test_the_faq_says_no_token_or_account_is_needed():
    text = section(DOC.read_text(), FAQ).lower()
    assert "no token" in text and "no account" in text


def test_the_faq_says_where_the_commit_hash_comes_from():
    text = section(DOC.read_text(), FAQ)
    assert "git rev-parse HEAD" in text and "40" in text


def test_the_faq_says_how_to_drop_a_scanner_you_do_not_need():
    text = section(DOC.read_text(), FAQ)
    assert "remove its name from `require`" in text
    assert "Checkov" in text and "Terraform" in text


def test_the_faq_says_what_the_tool_never_does_with_your_reports():
    text = section(DOC.read_text(), FAQ).lower()
    assert "does not send" in text or "never sends" in text


# ---------- the copy-paste job ----------


def example():
    return EXAMPLE.read_text()


def test_the_example_job_exists_and_says_where_to_copy_it():
    assert example().startswith("# Copy this file to .github/workflows/")


def test_the_example_is_read_only_and_has_no_secrets():
    text = example()
    assert re.search(r"(?m)^permissions:\n  contents: read\n", text)
    assert "write" not in text.lower().replace("the build", "")
    assert "secrets." not in text and "GITHUB_TOKEN" not in text
    assert "${{ github." not in text  # nothing from outside can reach a shell script


def test_every_action_in_the_example_is_pinned_to_a_full_commit_hash():
    uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)", example())
    assert len(uses) == 3
    for item in uses:
        if item.startswith("frankberlintech/devsecops-assistant@"):
            assert item.endswith("@<full-commit-sha>")
        else:
            assert re.search(r"@[0-9a-f]{40}$", item), item


def test_the_example_requires_exactly_the_scanners_it_runs():
    match = re.search(r"(?m)^\s*require:\s*(\S+)", example())
    assert match
    required = set(match.group(1).split(","))
    assert required == set(registry.SCANNERS)


def test_the_example_saves_each_report_where_the_docs_say():
    text = example().replace("\\\n", " ")
    for part in ("gitleaks.json", "trivy.json", "semgrep.sarif", "zizmor.sarif"):
        assert f'"$RUNNER_TEMP/reports/{part}"' in text, part
    assert re.search(r'checkov@[\d.]+ [^\n]*--output-file-path "\$RUNNER_TEMP/reports"', text)


def test_no_scanner_in_the_example_decides_the_result():
    text = example().replace("\\\n", " ")
    assert re.search(r'gitleaks"? git [^\n]*--exit-code 0', text)
    assert re.search(r"checkov@[\d.]+ [^\n]*--soft-fail", text)
    assert "|| true" not in text and "continue-on-error" not in text
    assert "--exit-code 1" not in text


def test_the_example_pins_every_tool_version_and_checks_the_downloads():
    text = example()
    for tool in ("semgrep", "checkov", "zizmor"):
        assert re.search(rf"uvx {tool}@\d+\.\d+\.\d+ ", text), tool
    assert text.count("sha256sum --check --strict") == 2
    assert "--offline" in text and "--metrics off" in text


def test_the_example_uses_the_same_checked_tool_versions_as_our_own_pipeline():
    ci = CI.read_text()
    for variable in ("GITLEAKS_VERSION", "GITLEAKS_SHA256", "TRIVY_VERSION", "TRIVY_SHA256"):
        ours = re.search(rf"{variable}:\s*(\S+)", ci).group(1)
        theirs = re.search(rf"{variable}:\s*(\S+)", example()).group(1)
        assert ours == theirs, variable


def test_the_doc_and_the_readme_point_at_the_example():
    assert "examples/review-job.yml" in DOC.read_text()
    assert "docs/examples/review-job.yml" in (ROOT / "README.md").read_text()


@pytest.mark.skipif(
    shutil.which("zizmor") is None and not (Path(sys.executable).parent / "zizmor").exists(),
    reason="zizmor is not installed in this environment (run `uv sync`)",
)
def test_the_example_job_passes_the_review_we_ask_everyone_else_to_run(tmp_path):
    """The real zizmor audits the copy-paste job. We do not ship what we would fail."""
    binary = shutil.which("zizmor") or str(Path(sys.executable).parent / "zizmor")
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    fake_hash = "0123456789abcdef0123456789abcdef01234567"
    (workflows / "security-review.yml").write_text(
        example().replace("<full-commit-sha>", fake_hash)
    )
    done = subprocess.run(  # noqa: S603 - fixed arguments, a locked tool
        [binary, "--offline", "--format", "sarif", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-500:]
    import json

    found = sarif.parse(json.loads(done.stdout))
    blocking = [f for f in found if f.severity in ("HIGH", "CRITICAL")]
    assert not blocking, [(f.id, f.location) for f in blocking]


# ---------- the limit of zizmor's default mode is written down ----------

WORKFLOW_GUIDE = ROOT / "docs" / "workflow-review.md"
ADR = ROOT / "docs" / "adr" / "0018-read-zizmor-reports.md"


def test_the_workflow_guide_tells_the_truth_about_zizmors_default_mode():
    text = " ".join(WORKFLOW_GUIDE.read_text().split())
    assert "permissions: write-all" in text
    assert "`pedantic`" in text and "`regular`" in text
    assert "job level" in text or "job-level" in text
    assert "never fail the build" in text  # the extra notes are low and cannot block


def test_the_decision_record_lists_the_default_mode_limit():
    text = " ".join(ADR.read_text().split())
    assert "permissions: write-all" in text
    assert "--persona pedantic" in text


def test_the_adopter_table_row_for_zizmor_points_at_the_persona_setting():
    text = section(DOC.read_text(), TABLE)
    assert "ZIZMOR_PERSONA" in text and "pedantic" in text
