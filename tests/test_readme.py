"""Guards for README.md: the first page people see must be true and safe to copy."""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
IMAGE = ROOT / "docs" / "images" / "review-summary.png"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def text() -> str:
    assert README.is_file(), "README.md is missing"
    return README.read_text()


def headings() -> list[str]:
    return re.findall(r"^#{1,3} (.+)$", text(), flags=re.MULTILINE)


def run_check(*args: str) -> subprocess.CompletedProcess[str]:
    code = "import sys; from devsecops_assistant import check; sys.exit(check.main(sys.argv[1:]))"
    return subprocess.run(  # noqa: S603 - fixed interpreter and our own code
        [sys.executable, "-c", code, *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=60,
    )


def check_help() -> str:
    run = run_check("--help")
    return run.stdout + run.stderr


def test_the_title_is_the_working_title():
    assert text().startswith("# DevSecOps Assistant\n")


def test_the_main_sections_are_present():
    found = headings()
    for wanted in (
        "Why",
        "Is this for you?",
        "See it in action",
        "How it works",
        "Design principles",
        "Guardrails",
        "Tools",
        "Supported scanners",
        "Use it in a pipeline",
        "Quick start",
        "Connect it to an AI client",
        "Project layout",
        "Roadmap",
        "Limitations",
        "Contributing",
        "Licence",
        "Author",
        "Design decisions",
        "Secure pipeline guide",
    ):
        assert wanted in found, f"missing section: {wanted}"


def test_every_relative_link_and_image_points_at_a_real_file():
    for target in re.findall(r"!?\[[^\]]*\]\(([^)\s]+)\)", text()):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        assert (ROOT / target.split("#")[0]).exists(), f"broken link: {target}"


def test_every_image_has_alt_text():
    images = re.findall(r"!\[([^\]]*)\]\(", text())
    assert images, "the README should show a picture of the pipeline summary"
    assert all(alt.strip() for alt in images)


def test_the_screenshot_is_a_small_real_png():
    assert IMAGE.is_file()
    assert IMAGE.read_bytes()[:8] == PNG_MAGIC
    assert IMAGE.stat().st_size < 500_000


def test_the_screenshot_is_linked_from_the_readme():
    assert "docs/images/review-summary.png" in text()


def test_every_action_example_is_pinned():
    refs = re.findall(r"uses:\s*(\S+)", text())
    assert refs, "the README should show how to use the Action"
    for reference in refs:
        assert reference.endswith("@<full-commit-sha>") or re.search(
            r"@[0-9a-f]{40}$", reference
        ), f"not pinned: {reference}"
    assert not re.search(r"uses:\s*\S+@(main|master|v\d)", text())


def test_the_readme_says_to_pin_the_action():
    assert "full commit" in text().lower()


def test_exit_codes_are_explained_and_an_error_is_never_a_pass():
    page = text()
    for code in ("`0`", "`1`", "`2`"):
        assert code in page
    assert re.search(r"error[^.\n]*never[^.\n]*pass", page, flags=re.IGNORECASE)


def test_every_check_option_named_in_the_readme_exists():
    section = text().split("## Use it in a pipeline", 1)[1].split("\n## ", 1)[0]
    flags = set(re.findall(r"--[a-z][a-z-]+", section))
    assert {"--fail-on", "--require", "--sarif"} <= flags
    available = check_help()
    for flag in flags:
        assert flag in available, f"check has no option {flag}"


def test_the_project_layout_lists_only_real_things():
    block = re.search(r"## Project layout\n+```text\n(.*?)```", text(), flags=re.DOTALL)
    assert block, "project layout block is missing"
    for line in block.group(1).splitlines():
        match = re.match(r"^(?:[│├└─\s]*)(\S+)\s{2,}", line)
        if not match:
            continue
        name = match.group(1).rstrip("/")
        found = (
            list((ROOT / "src" / "devsecops_assistant").glob(name))
            or list(ROOT.glob(name))
            or list(ROOT.glob(f"*/{name}"))
        )
        assert found, f"layout lists something that does not exist: {name}"


def test_the_layout_mentions_the_newer_parts():
    block = text().split("## Project layout", 1)[1].split("\n## ", 1)[0]
    for name in ("check.py", "analysis.py", "rollup.py", "action.yml", "docs/"):
        assert name in block, f"layout does not mention {name}"


def test_the_scanner_table_is_up_to_date():
    table = text().split("## Supported scanners", 1)[1].split("\n## ", 1)[0]
    assert "Misconfigurations" in table
    for built in ("Semgrep", "Checkov"):
        row = next(line for line in table.splitlines() if built in line)
        assert "Built" in row and "SARIF" in row, f"{built} should be a built SARIF scanner"
    assert "Planned" in table  # more SARIF scanners, such as CodeQL, are still planned
    assert "CodeQL" in table
    assert "Trivy misconfiguration readers" not in table


def test_the_readme_says_which_file_types_the_reports_folder_takes():
    section = text().split("## Use it in a pipeline", 1)[1].split("\n## ", 1)[0]
    assert ".json" in section and ".sarif" in section
    assert "outside the reports folder" in section


def test_the_roadmap_has_no_stale_items():
    roadmap = text().split("## Roadmap", 1)[1].split("\n## ", 1)[0]
    done, upcoming = roadmap.split("Next:", 1)
    for finished in ("CI for this repo", "Clearer output", "Trivy misconfiguration"):
        assert finished not in upcoming, f"already done, still listed as next: {finished}"
    for built in ("pipeline", "SARIF", "GitHub Action", "CI for this repo", "Semgrep", "Checkov"):
        assert built in done, f"done list does not mention {built}"
    assert "Semgrep reader" not in upcoming
    assert "CodeQL" in upcoming


def test_the_licence_section_names_the_licence_and_links_the_files():
    section = text().split("## Licence", 1)[1].split("\n## ", 1)[0]
    assert "Apache License 2.0" in section
    assert "(LICENSE)" in section and "(SECURITY.md)" in section
    assert "no licence" not in section.lower()


def test_the_readme_is_honest_about_sarif_and_private_repositories():
    page = text().lower()
    assert "needs a public repository" in page
    assert "sarif" in page


def test_no_secret_looking_values_and_no_personal_email():
    page = text()
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", page)
    assert not re.search(r"AKIA[0-9A-Z]{16}", page)
    assert "@gmail." not in page and "@yahoo." not in page
    assert "users.noreply" not in page


def test_the_quick_start_commands_really_work():
    run = run_check("sample_reports")
    assert run.returncode == 1  # the fake reports hold findings, so the check fails
    assert run.stdout.startswith("RESULT: FAIL")
    assert "check sample_reports" in text()
    shown = re.search(r"```text\n(RESULT: FAIL\n.*?)```", text(), flags=re.DOTALL)
    assert shown, "the README should show the real output"
    assert shown.group(1).strip() == "\n".join(run.stdout.splitlines()[:3])
