"""Guards for the CI workflow: every rule here exists to keep the pipeline itself safe."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def test_there_is_a_workflow():
    assert WORKFLOWS, "expected at least one workflow in .github/workflows"


def test_every_action_is_pinned_to_a_full_commit_sha():
    for path in WORKFLOWS:
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            match = re.match(r"\s*-?\s*uses:\s*(\S+)", line)
            if match and not match.group(1).startswith("./"):
                assert re.search(r"@[0-9a-f]{40}$", match.group(1)), (
                    f"{path.name}:{number} is not pinned to a commit SHA: {match.group(1)}"
                )


# The only write access any workflow may ask for: the Pages deploy job, and nothing else.
ALLOWED_WRITES = {"pages.yml": {"pages", "id-token"}}


def test_default_permissions_are_read_only():
    for path in WORKFLOWS:
        text = path.read_text()
        assert re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", text), path.name
        # No top-level grant other than contents: read.
        top = re.search(r"(?m)^permissions:\s*\n((?:[ \t]+\S.*\n)+)", text)
        assert top and top.group(1).strip() == "contents: read", path.name
        granted = set(re.findall(r"(?m)^\s+([\w-]+):\s*write\b", text))
        assert granted <= ALLOWED_WRITES.get(path.name, set()), (
            f"{path.name} grants write access to: {sorted(granted)}"
        )
        assert "write-all" not in text and "permissions: write" not in text


def test_the_publishing_job_is_the_only_one_with_write_access():
    text = (ROOT / ".github" / "workflows" / "pages.yml").read_text()
    build = re.search(r"(?ms)^  build:\s*$(.*?)(?=^  deploy:)", text).group(1)
    assert "write" not in build
    assert "permissions:" not in build  # the build job keeps the read-only default
    deploy = re.search(r"(?ms)^  deploy:\s*$(.*)", text).group(1)
    assert re.search(r"(?m)^      pages: write", deploy)
    assert re.search(r"(?m)^      id-token: write", deploy)


def test_the_ci_workflow_asks_for_no_write_access_at_all():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert not re.search(r"(?m)^\s+[\w-]+:\s*write\b", text)


def test_untrusted_pull_request_code_never_gets_secrets():
    for path in WORKFLOWS:
        assert "pull_request_target" not in path.read_text(), path.name


def test_checkout_does_not_keep_the_token_for_later_steps():
    for path in WORKFLOWS:
        text = path.read_text()
        if "actions/checkout" in text:
            assert "persist-credentials: false" in text, path.name


def test_the_workflow_runs_the_tests_from_the_locked_dependencies():
    text = "\n".join(p.read_text() for p in WORKFLOWS)
    assert "uv sync --locked" in text
    assert "uv run pytest" in text


# ---- step 1b: security scans in CI ------------------------------------------------


def all_text():
    return "\n".join(p.read_text() for p in WORKFLOWS)


def test_every_checkout_drops_the_token():
    text = all_text()
    assert text.count("actions/checkout@") == text.count("persist-credentials: false")


def test_downloaded_tools_are_pinned_and_checksum_verified():
    text = all_text()
    downloads = len(re.findall(r"\bcurl\b", text))
    assert downloads >= 2  # gitleaks and trivy
    assert text.count("sha256sum --check --strict") >= downloads
    for name in ("GITLEAKS_SHA256", "TRIVY_SHA256"):
        assert re.search(rf"{name}:\s*[0-9a-f]{{64}}\b", text), f"{name} must be a full SHA-256"
    for name in ("GITLEAKS_VERSION", "TRIVY_VERSION"):
        assert re.search(rf"{name}:\s*\d+\.\d+\.\d+\b", text), f"{name} must be an exact version"


def test_the_whole_git_history_is_scanned_for_secrets_and_values_are_never_printed():
    text = all_text()
    assert re.search(r'gitleaks"? git\b', text) and "fetch-depth: 0" in text
    command = next(line for line in text.splitlines() if re.search(r'gitleaks"? git\b', line))
    assert "--redact" in command  # run logs can become public: never print a secret value
    assert "--exit-code 1" in command  # a leak must fail the build


def test_dependency_scan_fails_the_build_on_serious_fixable_problems():
    text = all_text()
    assert "trivy" in text.lower()
    assert "--severity HIGH,CRITICAL" in text
    assert "--ignore-unfixed" in text


def test_scan_jobs_stay_read_only_and_never_use_secrets():
    text = all_text()
    assert "secrets." not in text
    assert "${{ github.event" not in text  # untrusted event text must never reach a shell


# ---- code quality gates -----------------------------------------------------------


def test_ci_checks_style_lint_and_types():
    text = all_text()
    for command in ("ruff check", "ruff format --check", "mypy"):
        assert command in text, f"CI must run: {command}"


def test_the_quality_tools_have_strict_settings_in_the_repository():
    assert "strict = True" in (ROOT / "mypy.ini").read_text()
    ruff = (ROOT / "ruff.toml").read_text()
    assert '"S"' in ruff  # security rules stay switched on


def test_the_lint_job_checks_the_shell_scripts():
    lint = re.search(r"(?ms)^  lint:\s*$(.*?)(?=^  [a-z-]+:\s*$|\Z)", all_text())
    assert lint, "no lint job"
    assert re.search(r"shellcheck\b[^\n]*scripts/", lint.group(1))
