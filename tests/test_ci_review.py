"""Guards for the `review` CI job: our own tool reviews our own scan results.

The scanners save their reports as files, then `devsecops-assistant check` reads them
(decisions 0009 and 0010). The project is its own first user. Every rule here keeps
that job honest: it must not hide failures or loosen the policy to look green.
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


def test_the_review_job_runs_our_own_command_on_the_saved_reports():
    review = job("review")
    assert re.search(r'uv run devsecops-assistant check "\$RUNNER_TEMP/reports"', review)


def test_the_review_job_requires_both_scanners():
    assert "--require trivy,gitleaks" in job("review")


def test_the_review_job_writes_the_job_summary_page():
    assert '--summary "$GITHUB_STEP_SUMMARY"' in job("review")


def test_the_review_job_stays_strict():
    review = job("review")
    assert "--fail-on high" in review
    assert "--allow-secrets" not in review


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


def test_the_review_job_uses_locked_dependencies_and_has_a_time_limit():
    review = job("review")
    assert "uv sync --locked" in review
    assert re.search(r"timeout-minutes:\s*\d+", review)


def test_the_tool_versions_match_the_other_jobs():
    for variable in ("GITLEAKS_VERSION", "GITLEAKS_SHA256", "TRIVY_VERSION", "TRIVY_SHA256"):
        values = re.findall(rf"{variable}:\s*(\S+)", text())
        assert len(values) >= 2, variable
        assert len(set(values)) == 1, f"{variable} differs between jobs: {values}"
