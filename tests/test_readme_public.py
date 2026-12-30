"""The README as the public front page: every example must be true and safe to copy.

Examples are not trusted by eye. They are compared with what the real tool prints.
"""

import json
import re
import tomllib
from datetime import date
from pathlib import Path

import pytest

from devsecops_assistant import analysis, check, findings, registry, waivers

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
EXAMPLE = ROOT / "docs" / "examples" / "waivers.example.toml"
REPORTS = ROOT / "sample_reports"


def text():
    return README.read_text()


def section(title):
    return text().split(f"## {title}", 1)[1].split("\n## ", 1)[0]


def blocks(body, language):
    return re.findall(rf"```{language}\n(.*?)```", body, flags=re.DOTALL)


@pytest.fixture
def run_today(monkeypatch, capsys):
    monkeypatch.setattr(waivers, "today", lambda: date(2026, 12, 30))
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)

    def run(*argv):
        check.main([str(a) for a in argv])
        return capsys.readouterr().out

    return run


# ---------- the badge and the opening ----------


def test_the_ci_badge_points_at_a_real_workflow():
    match = re.search(r"\[!\[CI status\]\((https://[^)]+)\)\]\((https://[^)]+)\)", text())
    assert match, "the README should open with a CI status badge"
    badge, link = match.groups()
    assert "frankberlintech/devsecops-assistant" in badge
    workflow = re.search(r"/workflows/([\w.-]+)/badge\.svg", badge).group(1)
    assert (ROOT / ".github" / "workflows" / workflow).is_file()
    assert link.endswith(f"/workflows/{workflow}")


def test_the_badge_comes_right_after_the_title():
    lines = text().splitlines()
    assert lines[0] == "# DevSecOps Assistant"
    assert lines[2].startswith("[![CI status]")


# ---------- who it is for ----------


def test_the_readme_says_who_it_is_for_and_what_it_is_not():
    body = section("Is this for you?").lower()
    for phrase in ("a good fit if", "it is not", "a scanner", "never fixes"):
        assert phrase in body, phrase
    assert "(#limitations)" in body


# ---------- see it in action ----------


def test_the_explanation_shown_is_the_real_guided_output():
    shown = blocks(section("See it in action"), "text")[0].strip()
    result = analysis.analyze_report(
        REPORTS / "trivy-requests-sample.json", registry.parse_enabled(None)
    )
    first = sorted(result.findings, key=lambda f: f.severity)[0]
    data = findings.present(first, detail="guided")
    steps = "\n".join(f"  {n}. {step}" for n, step in enumerate(data["what_to_do"], start=1))
    expected = f"{data['headline']}\nWhy it matters: {data['why_it_matters']}\nWhat to do:\n{steps}"
    assert shown == expected


def test_the_waiver_output_shown_is_what_the_check_really_prints(run_today):
    body = section("See it in action")
    assert "--waivers docs/examples/waivers.example.toml" in body
    shown = blocks(body, "text")[1].strip().splitlines()
    out = run_today(REPORTS, "--waivers", EXAMPLE)
    real = out.splitlines()
    for line in shown:
        assert line in real, f"the README shows a line the tool does not print: {line}"


def test_the_waiver_example_waives_a_real_sample_finding(run_today):
    out = run_today(REPORTS, "--waivers", EXAMPLE)
    assert "Waived (1)" in out
    assert "Blocking findings: 20." in out  # 21 without the waiver
    assert "Blocking findings: 21." in run_today(REPORTS)


def test_the_example_waiver_file_is_valid_and_fictional(monkeypatch):
    monkeypatch.setattr(waivers, "today", lambda: date(2026, 12, 30))
    (waiver,) = waivers.load_waivers(str(EXAMPLE))
    assert (waiver.scanner, waiver.id, waiver.path) == ("semgrep", "demo.eval-use", "src/app.py")
    raw = EXAMPLE.read_text()
    assert raw.lstrip().startswith("#"), "the example should explain itself"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", raw)


def test_the_check_command_shown_in_action_is_the_quick_one():
    assert "uv run devsecops-assistant check sample_reports\n" in section("See it in action")


# ---------- connecting an AI client ----------


def test_the_claude_desktop_example_is_valid_json_with_no_secrets():
    (config,) = blocks(section("Connect it to an AI client"), "json")
    server = json.loads(config)["mcpServers"]["devsecops-assistant"]
    assert server["command"] == "uv"
    assert server["args"][-2:] == ["run", "devsecops-assistant"]
    assert "--directory" in server["args"]
    assert set(server["env"]) == {"REPORTS_DIR"}
    assert not re.search(r"(token|key|secret|password)", config, re.IGNORECASE)


def test_the_command_in_the_client_examples_is_the_real_entry_point():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "devsecops-assistant" in pyproject["project"]["scripts"]
    body = section("Connect it to an AI client")
    assert "claude mcp add" in body
    assert "REPORTS_DIR" in body
    assert "read-only" in text().lower() or "never writes" in body


def test_the_client_section_warns_about_real_secrets():
    assert "never put a real token or key" in section("Connect it to an AI client").lower()


# ---------- the Action example ----------


def test_the_action_example_names_this_repository_and_stays_pinned():
    page = text()
    assert "uses: frankberlintech/devsecops-assistant@<full-commit-sha>" in page
    assert "OWNER/REPO" not in page
    assert "40-character" in page


def test_the_sarif_upload_is_described_as_planned_not_waiting():
    page = text()
    assert "waits until this project goes public" not in page
    assert "is planned next" in page


# ---------- contributing ----------


def test_the_contributing_section_gives_the_real_checks():
    body = section("Contributing")
    lines = body.splitlines()
    for command in (
        "uv run pytest -q",
        "uv run ruff check . && uv run ruff format --check .",
        "uv run mypy",
    ):
        assert command in lines
    assert "SECURITY.md" in body
    assert "never commit a real secret" in body.lower()


# ---------- project files that visitors also see ----------


def test_the_stale_starter_notes_are_gone():
    assert not (ROOT / "SETUP.md").exists(), "SETUP.md describes the first version only"


def test_the_example_settings_name_every_scanner_and_file_type():
    example = (ROOT / ".env.example").read_text()
    for name in registry.SCANNERS:
        assert name in example, name
    assert ".sarif" in example and ".json" in example
    assert "REPORTS_DIR=./sample_reports" in example


def test_the_example_settings_hold_no_real_values():
    example = (ROOT / ".env.example").read_text()
    assert not re.search(r"(?m)^[A-Z_]*(TOKEN|KEY|SECRET|PASSWORD)[A-Z_]*=\S", example)


def test_the_package_metadata_is_ready_for_the_public():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert "Add your description" not in meta["description"]
    assert len(meta["description"]) > 30
    assert meta["license"] == "Apache-2.0"
    assert meta["license-files"] == ["LICENSE"]
    assert meta["urls"]["Repository"] == "https://github.com/frankberlintech/devsecops-assistant"
    assert meta["authors"], "the package should name its author"
    for author in meta["authors"]:
        assert author["name"] == "Nwaeke Frank"
        # An email is optional. If there is one, it must be the private noreply address.
        email = author.get("email")
        if email is not None:
            assert email.endswith("@users.noreply.github.com")
            assert "anthropic" not in email.lower()
    assert not re.search(r"@(gmail|yahoo|outlook)\.", (ROOT / "pyproject.toml").read_text())
