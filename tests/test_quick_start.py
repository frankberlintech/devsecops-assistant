"""The shortest path that really works: one scanner, one Action, and a release checklist.

The old quick start called `gitleaks` and `trivy` as if a GitHub runner already had them.
It does not, so the copy-paste failed. The quick-start job installs gitleaks at a fixed
version, checks the download, saves its report and lets our Action decide.
"""

import re
import shutil
import sys
from pathlib import Path

import pytest

from devsecops_assistant import check

ROOT = Path(__file__).resolve().parents[1]
QUICK = ROOT / "docs" / "examples" / "quick-start-job.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
ACTION_DOC = ROOT / "docs" / "github-action.md"
RELEASING = ROOT / "docs" / "releasing.md"
README = ROOT / "README.md"


def job():
    assert QUICK.is_file(), "docs/examples/quick-start-job.yml is missing"
    return QUICK.read_text()


def flat(text):
    return text.replace("\\\n", " ")


def section(text, title):
    match = re.search(rf"(?ms)^## {re.escape(title)}\s*$(.*?)(?=^## |\Z)", text)
    assert match, f"missing section: {title}"
    return match.group(1)


# ---------- the quick-start job ----------


def test_the_job_says_where_to_copy_it_and_what_to_replace():
    text = job()
    assert text.startswith("# Copy this file to .github/workflows/")
    assert "<full-commit-sha>" in text


def test_the_job_is_read_only_and_has_no_secrets_or_outside_input():
    text = job()
    assert re.search(r"(?m)^permissions:\n  contents: read\n", text)
    assert "write" not in text.lower()
    assert "secrets." not in text and "GITHUB_TOKEN" not in text
    assert "${{ github." not in text


def test_every_action_is_pinned_and_the_job_needs_no_other_setup_step():
    uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)", job())
    assert len(uses) == 2, uses  # checkout and our Action; the Action installs uv itself
    for item in uses:
        if item.startswith("frankberlintech/devsecops-assistant@"):
            assert item.endswith("@<full-commit-sha>")
        else:
            assert re.search(r"@[0-9a-f]{40}$", item), item


def test_the_job_reads_the_whole_history_and_keeps_no_credentials():
    text = job()
    assert "fetch-depth: 0" in text
    assert "persist-credentials: false" in text


def test_gitleaks_is_installed_at_the_same_checked_version_as_our_own_pipeline():
    ci, text = CI.read_text(), job()
    for variable in ("GITLEAKS_VERSION", "GITLEAKS_SHA256"):
        ours = re.search(rf"{variable}:\s*(\S+)", ci).group(1)
        theirs = re.search(rf"{variable}:\s*(\S+)", text).group(1)
        assert ours == theirs, variable
    assert text.count("sha256sum --check --strict") == 1


def test_gitleaks_saves_its_report_outside_the_checkout_and_does_not_decide():
    text = flat(job())
    match = re.search(r'"\$RUNNER_TEMP/gitleaks" git ([^\n]*)', text)
    assert match, "gitleaks is not run from the installed copy"
    command = match.group(1)
    for part in ("--redact", "--exit-code 0", "--report-format json"):
        assert part in command, part
    assert '--report-path "$RUNNER_TEMP/reports/gitleaks.json"' in command
    assert "|| true" not in text and "continue-on-error" not in text


def test_the_action_requires_gitleaks_and_only_gitleaks():
    match = re.search(r"(?m)^\s*require:\s*(\S+)", job())
    assert match and match.group(1) == "gitleaks"
    assert "reports: ${{ runner.temp }}/reports" in job()
    assert "fail-on: high" in job()


@pytest.mark.skipif(
    shutil.which("zizmor") is None and not (Path(sys.executable).parent / "zizmor").exists(),
    reason="zizmor is not installed in this environment (run `uv sync`)",
)
def test_the_quick_start_job_passes_the_review_we_ask_everyone_else_to_run(tmp_path, capsys):
    import subprocess

    binary = shutil.which("zizmor") or str(Path(sys.executable).parent / "zizmor")
    repo = tmp_path / "repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "security-review.yml").write_text(
        job().replace("<full-commit-sha>", "0123456789abcdef0123456789abcdef01234567")
    )
    reports = tmp_path / "reports"
    reports.mkdir()
    done = subprocess.run(  # noqa: S603 - fixed arguments, a locked tool
        [binary, "--offline", "--persona", "pedantic", "--format", "sarif", str(repo)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-500:]
    (reports / "zizmor.sarif").write_text(done.stdout)
    code = check.main([str(reports), "--require", "zizmor", "--fail-on", "high"])
    out = capsys.readouterr().out
    assert code == check.PASS, out


# ---------- the documents ----------


def test_the_action_guide_quick_start_is_the_job_that_really_runs():
    block = section(ACTION_DOC.read_text(), "Quick start")
    assert "Install gitleaks" in block
    assert "trivy fs" not in block  # the old snippet called tools the runner does not have
    yaml = re.search(r"(?s)```yaml\n(.*?)```", block).group(1)
    body = re.sub(r"\A(?:#.*\n)+", "", job())
    assert yaml.strip() == body.strip()
    assert "examples/quick-start-job.yml" in block
    assert "examples/review-job.yml" in block


def test_the_guide_says_where_to_find_the_hash_from_a_release():
    text = ACTION_DOC.read_text()
    faq = section(text, "Questions teams ask")
    assert "git rev-parse HEAD" in faq
    assert "git ls-remote" in faq and "refs/tags/v0.1.0" in faq
    assert re.search(r"(?i)never (a|pin a) tag|never a tag", text)


def test_the_readme_links_the_quick_start_job_and_the_release_checklist():
    text = README.read_text()
    assert "](docs/examples/quick-start-job.yml)" in text
    assert "](docs/releasing.md)" in text


# ---------- the release checklist ----------


def releasing():
    assert RELEASING.is_file(), "docs/releasing.md is missing"
    return RELEASING.read_text()


def test_the_checklist_has_every_part_a_maintainer_needs():
    text = releasing()
    for title in (
        "Before you tag",
        "Create the release",
        "Write the release notes",
        "Check it from outside",
    ):
        section(text, title)


def test_before_tagging_the_checks_and_the_ai_test_must_be_done():
    part = section(releasing(), "Before you tag")
    assert "master" in part and "five" in part.lower()
    assert "ai-connection-test.md" in part
    assert "git status" in part


def test_the_release_notes_carry_the_full_hash_and_the_pin_rule():
    part = section(releasing(), "Write the release notes")
    assert "git rev-parse HEAD" in part
    assert "<full-commit-sha>" in part
    assert "uses: frankberlintech/devsecops-assistant@" in part
    assert re.search(r"(?i)never move a tag|do not move a tag", releasing())


def test_the_outside_check_uses_ls_remote_and_compares_the_hash():
    part = section(releasing(), "Check it from outside")
    assert "git ls-remote" in part and "refs/tags/v0.1.0" in part


def test_the_checklist_holds_no_tokens():
    assert not re.search(r"(?i)ghp_|github_pat_|AKIA[0-9A-Z]{12}|-----BEGIN", releasing())
