# ruff: noqa: S603, S607
# These tests run the real `bash` with fixed arguments, on purpose.
"""The reusable GitHub Action (decision 0013).

Two kinds of test. Static ones read `action.yml` and keep it safe. Behaviour ones run the
real script, `scripts/action-check.sh`, the way the runner does: inputs arrive as
environment variables, and a stand-in `uv` either records what it was asked to run or
hands over to the real `check` command, so the whole chain is exercised.
"""

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
SCRIPT = ROOT / "scripts" / "action-check.sh"
INPUTS = (
    "reports",
    "fail-on",
    "require",
    "allow-secrets",
    "summary",
    "waivers-file",
    "strict-suppressions",
    "sarif-file",
    "json-file",
)

SHIM = """#!/bin/bash
if [ "${FAKE_UV_MODE:-record}" = "record" ]; then
  printf '%s\\n' "$@" > "$FAKE_UV_RECORD"
  echo "${UV_PROJECT_ENVIRONMENT:-}" > "$FAKE_UV_RECORD.env"
  exit "${FAKE_UV_EXIT:-0}"
fi
while [ $# -gt 0 ] && [ "$1" != "devsecops-assistant" ]; do shift; done
shift
exec "$FAKE_UV_PYTHON" -c 'import sys
from devsecops_assistant import main
sys.argv = ["devsecops-assistant", *sys.argv[1:]]
main()' "$@"
"""


def action_text():
    return ACTION.read_text()


def input_names():
    block = re.search(r"(?ms)^inputs:\s*$(.*?)^runs:", action_text())
    assert block, "action.yml has no inputs: block before runs:"
    return re.findall(r"(?m)^  ([a-z-]+):\s*$", block.group(1))


def input_block(name):
    block = re.search(
        rf"(?ms)^  {re.escape(name)}:\s*$(.*?)(?=^  [a-z-]+:\s*$|^runs:)", action_text()
    )
    assert block, f"input {name!r} not found"
    return block.group(1)


# ---- action.yml: the shape --------------------------------------------------------


def test_the_action_file_exists_and_is_a_composite_action():
    assert ACTION.is_file(), "action.yml is missing"
    text = action_text()
    assert re.search(r"(?m)^name:\s*\S", text)
    assert re.search(r"(?m)^description:\s*\S", text)
    assert re.search(r"(?m)^runs:\s*$", text)
    assert re.search(r"(?m)^  using:\s*composite\s*$", text)


def test_the_inputs_are_exactly_the_documented_ones():
    assert sorted(input_names()) == sorted(INPUTS)


def test_reports_is_the_only_required_input():
    assert "required: true" in input_block("reports")
    for name in INPUTS:
        if name != "reports":
            assert "required: true" not in input_block(name), name


def test_the_defaults_are_the_strict_ones():
    assert re.search(r"default:\s*[\"']?high[\"']?\s*$", input_block("fail-on"), re.M)
    assert re.search(r"default:\s*[\"']?false[\"']?\s*$", input_block("allow-secrets"), re.M)
    assert re.search(r"default:\s*[\"']?true[\"']?\s*$", input_block("summary"), re.M)


def test_every_input_has_a_description():
    for name in INPUTS:
        assert re.search(r"description:\s*\S", input_block(name)), name


# ---- action.yml: the safety rules -------------------------------------------------


def test_every_action_it_uses_is_pinned_to_a_full_commit_sha():
    uses = re.findall(r"(?m)^\s*-?\s*uses:\s*(\S+)", action_text())
    assert uses, "expected the Action to set up uv"
    for reference in uses:
        assert re.search(r"@[0-9a-f]{40}$", reference), f"not pinned: {reference}"


def test_inputs_reach_the_script_only_through_environment_variables():
    """An input pasted into a `run:` line could become shell code. So `${{` may only appear
    on an environment line of the form `INPUT_NAME: ${{ inputs.name }}`."""
    for number, line in enumerate(action_text().splitlines(), start=1):
        if "${{" in line:
            assert re.fullmatch(r"\s+INPUT_[A-Z_]+:\s*\$\{\{ inputs\.[a-z-]+ \}\}", line), (
                f"action.yml:{number} uses an expression outside an env mapping: {line.strip()}"
            )


def test_each_input_is_passed_under_its_matching_variable_name():
    text = action_text()
    for name in INPUTS:
        variable = "INPUT_" + name.upper().replace("-", "_")
        assert re.search(
            rf"(?m)^\s+{variable}:\s*\$\{{\{{ inputs\.{re.escape(name)} \}}\}}\s*$", text
        ), f"{name} is not passed as {variable}"


def test_every_run_step_names_its_shell():
    text = action_text()
    assert text.count("run:") == text.count("shell: bash")
    assert text.count("run:") >= 1


def test_the_check_step_runs_our_script_from_the_action_folder():
    assert 'bash "$GITHUB_ACTION_PATH/scripts/action-check.sh"' in action_text()


def test_the_action_sets_up_uv_before_it_runs_the_check():
    text = action_text()
    assert text.index("astral-sh/setup-uv@") < text.index("action-check.sh")


def test_the_action_hides_no_failure_and_downloads_nothing_else():
    text = action_text()
    for forbidden in ("|| true", "continue-on-error", "curl ", "wget ", "secrets.", "github.token"):
        assert forbidden not in text, forbidden


# ---- the script: the shape --------------------------------------------------------


def test_the_script_exists_and_fails_on_any_error():
    assert SCRIPT.is_file(), "scripts/action-check.sh is missing"
    text = SCRIPT.read_text()
    assert text.startswith("#!/bin/bash\n")
    assert "set -euo pipefail" in text


def test_the_script_uses_locked_dependencies_without_dev_tools():
    text = SCRIPT.read_text()
    assert "--locked" in text
    assert "--no-dev" in text


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not installed")
def test_shellcheck_is_clean_on_every_script():
    scripts = [*sorted((ROOT / "scripts").glob("*.sh")), ROOT / "scripts" / "hooks" / "pre-push"]
    result = subprocess.run(
        ["shellcheck", *map(str, scripts)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout


# ---- the script: what it asks `uv` to run -----------------------------------------


@pytest.fixture
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "uv"
    shim.write_text(SHIM)
    shim.chmod(0o755)
    return tmp_path


def run_script(box, mode="record", exit_code=0, **inputs):
    """Run the script like the runner. Inputs are given as REPORTS=..., FAIL_ON=..., and so on."""
    env = {
        "PATH": f"{box / 'bin'}:{os.environ['PATH']}",
        "HOME": str(box),
        "RUNNER_TEMP": str(box / "runner"),
        "GITHUB_STEP_SUMMARY": str(box / "summary.md"),
        "FAKE_UV_MODE": mode,
        "FAKE_UV_RECORD": str(box / "uv-args.txt"),
        "FAKE_UV_EXIT": str(exit_code),
        "FAKE_UV_PYTHON": sys.executable,
    }
    for key, value in inputs.items():
        env[f"INPUT_{key}"] = value
    result = subprocess.run(
        ["bash", str(SCRIPT)], env=env, cwd=box, capture_output=True, text=True, check=False
    )
    record = box / "uv-args.txt"
    args = record.read_text().splitlines() if record.exists() else None
    return result, args


def test_with_only_the_required_input_it_runs_the_strict_defaults(box):
    result, args = run_script(box, REPORTS="reports")
    assert result.returncode == 0, result.stderr
    assert args == [
        "run",
        "--locked",
        "--no-dev",
        "--project",
        str(ROOT),
        "devsecops-assistant",
        "check",
        "--fail-on=high",
        f"--summary={box / 'summary.md'}",
        "--",
        "reports",
    ]


def test_the_tool_environment_lives_in_the_runner_temp_folder_not_the_repository(box):
    run_script(box, REPORTS="reports")
    environment = (box / "uv-args.txt.env").read_text().strip()
    assert environment == str(box / "runner" / "devsecops-assistant-venv")


def test_fail_on_is_passed_on(box):
    _, args = run_script(box, REPORTS="r", FAIL_ON="critical")
    assert "--fail-on=critical" in args


def test_require_is_passed_on_only_when_given(box):
    _, with_it = run_script(box, REPORTS="r", REQUIRE="trivy,gitleaks")
    assert "--require=trivy,gitleaks" in with_it
    _, without = run_script(box, REPORTS="r", REQUIRE="")
    assert not any(arg.startswith("--require") for arg in without)


@pytest.mark.parametrize("value", ["", "false"])
def test_secrets_fail_the_build_unless_allowed(box, value):
    _, args = run_script(box, REPORTS="r", ALLOW_SECRETS=value)
    assert "--allow-secrets" not in args


def test_allow_secrets_true_is_passed_on(box):
    _, args = run_script(box, REPORTS="r", ALLOW_SECRETS="true")
    assert "--allow-secrets" in args


@pytest.mark.parametrize("value", ["yes", "True", "TRUE", "1", "on", "false "])
def test_a_boolean_that_is_not_exactly_true_or_false_is_an_error(box, value):
    result, args = run_script(box, REPORTS="r", ALLOW_SECRETS=value)
    assert result.returncode == 2
    assert args is None, "uv must not run when an input is invalid"
    assert "allow-secrets" in result.stderr


def test_the_waivers_file_is_passed_on_only_when_given(box):
    _, with_it = run_script(box, REPORTS="r", WAIVERS_FILE=".devsecops/waivers.toml")
    assert "--waivers=.devsecops/waivers.toml" in with_it
    _, without = run_script(box, REPORTS="r", WAIVERS_FILE="")
    assert not any(arg.startswith("--waivers") for arg in without)


def test_a_waivers_file_that_looks_like_an_option_stays_one_value(box):
    _, args = run_script(box, REPORTS="r", WAIVERS_FILE="--fail-on=low")
    assert "--waivers=--fail-on=low" in args
    assert args.count("--fail-on=high") == 1


def test_strict_suppressions_are_off_unless_asked_for(box):
    for value in ("", "false"):
        _, args = run_script(box, REPORTS="r", STRICT_SUPPRESSIONS=value)
        assert "--strict-suppressions" not in args
    _, args = run_script(box, REPORTS="r", STRICT_SUPPRESSIONS="true")
    assert "--strict-suppressions" in args


@pytest.mark.parametrize("value", ["yes", "True", "1", "false "])
def test_strict_suppressions_must_be_exactly_true_or_false(box, value):
    result, args = run_script(box, REPORTS="r", STRICT_SUPPRESSIONS=value)
    assert result.returncode == 2
    assert args is None
    assert "strict-suppressions" in result.stderr


def test_chain_a_waiver_lets_a_finding_through_and_is_listed(box):
    reports = box / "reports"
    reports.mkdir()
    (reports / "s.sarif").write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep OSS", "rules": []}},
                        "results": [
                            {
                                "ruleId": "demo.shell-true",
                                "level": "error",
                                "message": {"text": "m"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/app.py"},
                                            "region": {"startLine": 3},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        )
    )
    waivers = box / "waivers.toml"
    today = datetime.date.today()
    waivers.write_text(
        "[[waiver]]\n"
        'scanner = "semgrep"\nid = "demo.shell-true"\n'
        'reason = "A fixed config value, not user input."\nowner = "frank"\n'
        f"created = {today - datetime.timedelta(days=1)}\n"
        f"expires = {today + datetime.timedelta(days=60)}\n"
    )
    blocked, _ = run_script(box, "chain", REPORTS=str(reports))
    assert blocked.returncode == 1
    result, _ = run_script(box, "chain", REPORTS=str(reports), WAIVERS_FILE=str(waivers))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Waived (1)" in result.stdout


def test_the_summary_can_be_switched_off(box):
    _, args = run_script(box, REPORTS="r", SUMMARY="false")
    assert not any(arg.startswith("--summary") for arg in args)


def test_an_invalid_summary_value_is_an_error(box):
    result, args = run_script(box, REPORTS="r", SUMMARY="maybe")
    assert result.returncode == 2
    assert args is None
    assert "summary" in result.stderr


def test_the_summary_is_skipped_quietly_when_there_is_no_summary_page(box):
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        env={
            "PATH": f"{box / 'bin'}:{os.environ['PATH']}",
            "FAKE_UV_RECORD": str(box / "uv-args.txt"),
            "INPUT_REPORTS": "r",
        },
        cwd=box,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not any(
        a.startswith("--summary") for a in (box / "uv-args.txt").read_text().splitlines()
    )


def test_the_sarif_and_json_files_are_passed_on_when_given(box):
    _, args = run_script(box, REPORTS="r", SARIF_FILE="out/r.sarif", JSON_FILE="out/r.json")
    assert "--sarif=out/r.sarif" in args
    assert "--json=out/r.json" in args


def test_they_are_left_out_when_not_given(box):
    _, args = run_script(box, REPORTS="r")
    assert not any(a.startswith(("--sarif", "--json")) for a in args)


@pytest.mark.parametrize("value", ["", None])
def test_the_reports_input_is_required(box, value):
    inputs = {} if value is None else {"REPORTS": value}
    result, args = run_script(box, **inputs)
    assert result.returncode == 2
    assert args is None
    assert "reports" in result.stderr


def test_exit_codes_from_the_check_come_straight_through(box):
    for code in (0, 1, 2):
        result, _ = run_script(box, exit_code=code, REPORTS="r")
        assert result.returncode == code


# ---- the script: values can never become options or shell code --------------------


def test_the_folder_goes_after_a_double_dash_so_it_can_never_be_an_option(box):
    _, args = run_script(box, REPORTS="--allow-secrets")
    assert args[-2:] == ["--", "--allow-secrets"]
    assert "--allow-secrets" not in args[: args.index("--")]


def test_a_file_value_that_looks_like_an_option_stays_one_value(box):
    _, args = run_script(box, REPORTS="r", SARIF_FILE="--json", REQUIRE="--allow-secrets")
    assert "--sarif=--json" in args
    assert "--require=--allow-secrets" in args


def test_shell_characters_in_values_are_never_run(box):
    marker = box / "pwned"
    nasty = f"my dir/$(touch {marker}); touch {marker} `touch {marker}` && echo x"
    _, args = run_script(box, REPORTS=nasty, REQUIRE=nasty, SARIF_FILE=nasty)
    assert not marker.exists()
    assert args[-1] == nasty
    assert f"--require={nasty}" in args
    assert f"--sarif={nasty}" in args


# ---- the whole chain, with the real `check` command -------------------------------

CLEAN_TRIVY = {"SchemaVersion": 2, "Results": []}


def reports_in(box, *samples, extra=None):
    folder = box / "reports"
    folder.mkdir()
    for name in samples:
        shutil.copy(ROOT / "sample_reports" / name, folder)
    for name, content in (extra or {}).items():
        (folder / name).write_text(json.dumps(content))
    return str(folder)


def test_chain_clean_reports_pass_and_write_the_summary(box):
    folder = reports_in(box, extra={"trivy.json": CLEAN_TRIVY})
    result, _ = run_script(box, mode="real", REPORTS=folder)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (box / "summary.md").read_text().startswith("## Security check: PASS")


def test_chain_findings_fail_by_default(box):
    folder = reports_in(box, "trivy-requests-sample.json")
    result, _ = run_script(box, mode="real", REPORTS=folder)
    assert result.returncode == 1
    assert "RESULT: FAIL" in result.stdout


def test_chain_a_higher_threshold_lets_high_findings_pass(box):
    folder = reports_in(box, "trivy-requests-sample.json")
    result, _ = run_script(box, mode="real", REPORTS=folder, FAIL_ON="critical")
    assert result.returncode == 0, result.stdout


def test_chain_a_leaked_secret_fails_unless_allowed(box):
    folder = reports_in(box, "gitleaks-sample.json")
    failed, _ = run_script(box, mode="real", REPORTS=folder, FAIL_ON="critical")
    assert failed.returncode == 1
    allowed, _ = run_script(
        box, mode="real", REPORTS=folder, FAIL_ON="critical", ALLOW_SECRETS="true"
    )
    assert allowed.returncode == 0


def test_chain_a_missing_required_scanner_is_an_error(box):
    folder = reports_in(box, extra={"trivy.json": CLEAN_TRIVY})
    result, _ = run_script(box, mode="real", REPORTS=folder, REQUIRE="trivy,gitleaks")
    assert result.returncode == 2
    assert "gitleaks" in result.stdout


def test_chain_a_bad_severity_is_an_error(box):
    folder = reports_in(box, extra={"trivy.json": CLEAN_TRIVY})
    result, _ = run_script(box, mode="real", REPORTS=folder, FAIL_ON="banana")
    assert result.returncode == 2


def test_chain_a_folder_named_like_an_option_is_an_error_not_a_help_page(box):
    """Without the double dash, --help would print the help text and exit 0: a pass."""
    result, _ = run_script(box, mode="real", REPORTS="--help")
    assert result.returncode == 2
    assert "usage:" not in result.stdout.lower()


def test_chain_the_sarif_file_is_written_when_asked(box):
    folder = reports_in(box, "trivy-requests-sample.json")
    out = box / "out.sarif"
    result, _ = run_script(box, mode="real", REPORTS=folder, SARIF_FILE=str(out))
    assert result.returncode == 1
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_chain_an_error_writes_no_sarif_file(box):
    out = box / "out.sarif"
    result, _ = run_script(box, mode="real", REPORTS=str(box / "missing"), SARIF_FILE=str(out))
    assert result.returncode == 2
    assert not out.exists()
