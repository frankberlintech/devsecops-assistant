"""Guards for the `review` CI job: our own tool reviews our own scan results.

The scanners save their reports as files, then our own reusable Action (decision 0013)
reads them with `check` (decisions 0009 and 0010). The project is its own first user.
Every rule here keeps that job honest: it must not hide failures or loosen the policy
to look green.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"


def text():
    return CI.read_text()


def job(name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\s*$(.*?)(?=^  [a-z-]+:\s*$|\Z)", text())
    assert match, f"no job named {name!r} in ci.yml"
    return match.group(1)


def test_there_is_a_review_job():
    assert job("review")


def test_the_review_job_runs_our_own_action_on_the_saved_reports():
    review = job("review")
    assert re.search(
        r"(?m)^\s+- name: Review the results with our own tool\s*\n\s+uses: \./\s*$", review
    )
    assert "reports: ${{ runner.temp }}/reports" in review


def test_the_action_runs_after_the_scanners_have_saved_their_reports():
    review = job("review")
    assert review.index("Scan and save the reports") < review.index("uses: ./")


def test_the_review_job_requires_every_scanner_it_runs():
    assert "require: trivy,gitleaks,zizmor" in job("review")


def test_the_review_job_keeps_the_job_summary_page_on():
    review = job("review")
    assert "summary: false" not in review
    assert "summary: 'false'" not in review


def test_the_review_job_no_longer_runs_the_command_by_hand():
    assert "devsecops-assistant check" not in job("review")


def test_the_review_job_stays_strict():
    review = job("review")
    assert "fail-on: high" in review
    assert "allow-secrets" not in review


def test_the_review_job_does_not_hide_failing_steps():
    review = job("review")
    assert "|| true" not in review
    assert "continue-on-error" not in review


def test_the_review_job_saves_json_reports_outside_the_checkout():
    review = job("review")
    assert "--report-format json" in review  # gitleaks
    assert "--format json" in review  # trivy
    assert '"$RUNNER_TEMP/reports/gitleaks.json"' in review
    assert '"$RUNNER_TEMP/reports/trivy.json"' in review


def test_the_review_job_checks_every_download_against_a_checksum():
    assert job("review").count("sha256sum --check --strict") == 2


def test_the_review_job_scans_the_full_history_and_redacts_secrets():
    review = job("review")
    assert "fetch-depth: 0" in review
    assert re.search(r'gitleaks"? git\b[^\n]*--redact', review.replace("\\\n", " "))


def test_the_scanner_steps_do_not_decide_the_result_our_tool_does():
    review = job("review").replace("\\\n", " ")
    assert re.search(r'gitleaks"? git\b[^\n]*--exit-code 0', review)
    assert "--exit-code 1" not in review


def test_the_review_job_has_a_time_limit_and_the_action_uses_locked_dependencies():
    assert re.search(r"timeout-minutes:\s*\d+", job("review"))
    assert "--locked" in (ROOT / "scripts" / "action-check.sh").read_text()


def test_the_tool_versions_match_the_other_jobs():
    for variable in ("GITLEAKS_VERSION", "GITLEAKS_SHA256", "TRIVY_VERSION", "TRIVY_SHA256"):
        values = re.findall(rf"{variable}:\s*(\S+)", text())
        assert len(values) >= 2, variable
        assert len(set(values)) == 1, f"{variable} differs between jobs: {values}"
