"""This project reviews its own workflow files with zizmor (decision 0018).

The `review` job runs zizmor on the repository, saves the SARIF report next to the other
scanner reports, and our own Action reads it with `--require zizmor`. zizmor comes from
the lock file, so its version and file hashes are fixed like every other dependency.
"""

import re
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

from devsecops_assistant import check

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
GUIDE = ROOT / "docs" / "secure-pipeline.md"


def review_job():
    match = re.search(r"(?ms)^  review:\s*$(.*?)(?=^  [a-z-]+:\s*$|\Z)", CI.read_text())
    assert match
    return match.group(1)


def flat(text):
    return text.replace("\\\n", " ")


# ---------- zizmor is a locked development tool ----------


def test_zizmor_is_a_development_tool_not_a_runtime_dependency():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    dev = meta["dependency-groups"]["dev"]
    assert any(re.match(r"zizmor\s*>=\s*1\.\d+", item) for item in dev), dev
    assert not any("zizmor" in item for item in meta["project"]["dependencies"])


def test_zizmor_is_in_the_lock_file_with_file_hashes():
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    package = next(p for p in lock["package"] if p["name"] == "zizmor")
    assert re.fullmatch(r"\d+\.\d+\.\d+", package["version"])
    files = [*package.get("wheels", []), *([package["sdist"]] if "sdist" in package else [])]
    assert files, "no files are locked for zizmor"
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", f["hash"]) for f in files)


# ---------- the review job runs it and requires its report ----------


def test_the_review_job_sets_up_uv_before_it_saves_the_reports():
    review = review_job()
    assert "astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951" in review
    assert review.index("setup-uv") < review.index("Scan and save the reports")


def test_the_review_job_saves_a_zizmor_report_outside_the_checkout():
    command = flat(review_job())
    expected = (
        r"uv run --locked zizmor --offline --format sarif \. "
        r'> "\$RUNNER_TEMP/reports/zizmor\.sarif"'
    )
    assert re.search(expected, command)


def test_zizmor_runs_offline_and_gets_no_token():
    review = review_job()
    assert "--offline" in review
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "ZIZMOR_GITHUB_TOKEN", "secrets."):
        assert name not in review, name


def test_the_review_job_requires_all_three_reports():
    assert "require: trivy,gitleaks,zizmor" in review_job()


def test_the_zizmor_step_cannot_hide_a_failure():
    review = review_job()
    assert "|| true" not in review
    assert "continue-on-error" not in review
    assert "set +e" not in review


def test_the_policy_stays_as_strict_as_before():
    review = review_job()
    assert "fail-on: high" in review
    assert "allow-secrets" not in review
    assert "--waivers" not in review  # nothing is waived to make the project look clean


# ---------- the project passes its own review ----------


@pytest.mark.skipif(
    shutil.which("zizmor") is None and not (Path(sys.executable).parent / "zizmor").exists(),
    reason="zizmor is not installed in this environment (run `uv sync`)",
)
def test_our_own_workflows_pass_our_own_review(tmp_path, capsys, monkeypatch):
    """The real zizmor audits the real workflow files, and `check` decides."""
    import subprocess

    binary = shutil.which("zizmor") or str(Path(sys.executable).parent / "zizmor")
    reports = tmp_path / "reports"
    reports.mkdir()
    done = subprocess.run(  # noqa: S603 - fixed arguments, a locked tool
        [binary, "--offline", "--format", "sarif", str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-500:]
    (reports / "zizmor.sarif").write_text(done.stdout)
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)
    code = check.main([str(reports), "--require", "zizmor", "--fail-on", "high"])
    out = capsys.readouterr().out
    assert code == check.PASS, out
    assert "zizmor" in out


# ---------- the documents say so ----------


def test_the_secure_pipeline_guide_has_a_control_for_auditing_workflow_files():
    text = GUIDE.read_text()
    sections = re.split(r"(?m)^### \d+\. ", text)[1:]
    section = next(s for s in sections if s.startswith("Audit the workflow files"))
    for label in ("**Why it matters.**", "**How.**", "**In our CI.**"):
        assert label in section
    assert "uv run --locked zizmor --offline --format sarif" in section


def test_the_guide_counts_the_real_jobs_and_names_all_three_required_reports():
    text = GUIDE.read_text()
    jobs = re.findall(r"(?m)^  ([a-z-]+):\s*$", CI.read_text().split("jobs:", 1)[1])
    assert len(jobs) == 5
    assert "five jobs" in text and "four jobs" not in text
    assert "require: trivy,gitleaks,zizmor" in text


def test_the_workflow_guide_says_this_project_runs_it_on_itself():
    text = (ROOT / "docs" / "workflow-review.md").read_text()
    assert "## In this project's own pipeline" in text
    assert "review" in text.split("## In this project's own pipeline", 1)[1]
    assert "uv sync" in text


def test_the_decision_record_says_the_project_now_reviews_itself():
    text = (ROOT / "docs" / "adr" / "0018-read-zizmor-reports.md").read_text()
    assert "The next step is to run zizmor in this project's own pipeline" not in text
    assert "`review` job" in text and "own workflows" in text


def test_the_readme_and_the_site_list_it_as_done_and_not_as_next():
    readme = (ROOT / "README.md").read_text()
    site = (ROOT / "site" / "index.html").read_text()
    done = readme.split("Done:", 1)[1].split("Next:", 1)[0]
    next_readme = readme.split("Next:", 1)[1].split("\n## ", 1)[0]
    built = site.split("<h3>Built</h3>", 1)[1].split("<h3>Next</h3>", 1)[0]
    next_site = site.split("<h3>Next</h3>", 1)[1].split("<h3>Limits today</h3>", 1)[0]
    assert "zizmor" in done and "own workflows" in done
    assert "zizmor" in built and "own workflows" in built
    assert "zizmor" not in next_readme and "zizmor" not in next_site
