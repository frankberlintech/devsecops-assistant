"""`devsecops-assistant check <folder>`: the tool as a step in a CI pipeline.

It reads every report file in a folder with the same engine the assistant uses,
prints a short summary, and tells the pipeline what to do through its exit code:

    0  nothing at or above the chosen severity (and no secret, unless allowed)
    1  findings at or above it, or a leaked secret
    2  something could not be trusted: a report was unreadable, unknown, too large,
       switched off or missing, an output file could not be written, or the setup
       was wrong

An error is never reported as clean (decision 0006). The command needs no settings
file and no model, writes no audit log, and prints only our own reviewed wording
(never the scanner's free text, never secret values).

Optional files: --summary appends Markdown (for a CI job summary page) and --json
writes a machine-readable result. Both are built from the same result as the screen.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .analysis import Analysis, analyze_report
from .findings import Finding, count_findings, present, sort_findings
from .registry import SCANNERS, parse_enabled
from .rollup import build_actions, overview
from .scanners.common import SEVERITY_RANK, ReportError, clean_text, resolve_report

PASS, FAIL, ERROR = 0, 1, 2
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_ACTIONS_PER_REPORT = 5
JSON_SCHEMA_VERSION = 1
_PRIORITY_LABEL = {"do_first": "Do first", "do_soon": "Do soon", "plan": "Plan"}
_RESULT_WORD = {PASS: "pass", FAIL: "fail", ERROR: "error"}
# Characters that mean something in Markdown. Scanned text must never act on them.
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~&])")


@dataclass
class ReportResult:
    name: str
    analysis: Analysis
    actions: list[dict[str, Any]]


@dataclass
class Outcome:
    code: int
    fail_on: str
    allow_secrets: bool
    required: tuple[str, ...] = ()
    blocking: int = 0
    reports: list[ReportResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def policy(self) -> str:
        text = f"fail when any finding is {self.fail_on} or above"
        if self.allow_secrets:
            return text + " (secrets do not fail the build because --allow-secrets was given)."
        return text + ", and when any secret is found."


def _read_folder(folder: Path, enabled: frozenset[str]) -> tuple[dict[str, Analysis], list[str]]:
    """Read every .json file. Anything that cannot be trusted becomes an error line."""
    results: dict[str, Analysis] = {}
    errors: list[str] = []
    try:
        entries = sorted(entry.name for entry in folder.iterdir())
    except OSError:
        return results, ["The folder could not be read."]
    names = [name for name in entries if name.lower().endswith(".json")]
    if not names:
        return results, ["No reports (.json files) found in the folder."]
    for name in names:
        try:
            path = resolve_report(folder, name)
            results[name] = analyze_report(path, enabled)
        except ReportError as error:
            errors.append(f"{clean_text(name)}: {error}")
        except OSError:
            errors.append(f"{clean_text(name)}: The file could not be read.")
    return results, errors


def _parse_required(value: str | None) -> tuple[str, ...]:
    """The --require list as sorted scanner names. Raises ValueError if it is unusable."""
    if value is None:
        return ()
    names = {part.strip().lower() for part in value.split(",") if part.strip()}
    if not names:
        raise ValueError("--require is empty. Name at least one scanner, or leave it out.")
    unknown = sorted(names - set(SCANNERS))
    if unknown:
        shown = ", ".join(clean_text(name)[:40] for name in unknown)
        available = ", ".join(sorted(SCANNERS))
        raise ValueError(f"--require names unknown scanner(s): {shown}. Available: {available}.")
    return tuple(sorted(names))


def _evaluate(
    folder_arg: str, fail_on: str, allow_secrets: bool, require: str | None = None
) -> Outcome:
    outcome = Outcome(code=ERROR, fail_on=fail_on, allow_secrets=allow_secrets)
    try:
        enabled = parse_enabled(os.environ.get("ENABLED_SCANNERS"))
        outcome.required = _parse_required(require)
    except ValueError as error:
        outcome.errors = [f"Setup problem: {error}"]
        return outcome
    off = [name for name in outcome.required if name not in enabled]
    if off:
        outcome.errors = [
            f"Required scanner {name} is turned off. Ask an administrator to enable it."
            for name in off
        ]
        return outcome

    folder = Path(folder_arg).expanduser()
    if not folder.is_dir():
        outcome.errors = ["The folder was not found, or is not a folder."]
        return outcome

    results, errors = _read_folder(folder.resolve(), enabled)
    found = {analysed.scanner for analysed in results.values()}
    errors += [
        f"Required scanner {name} has no report in the folder. "
        "Did its pipeline step run and save its report?"
        for name in outcome.required
        if name not in found
    ]
    if errors:
        outcome.errors = errors
        return outcome

    limit = SEVERITY_RANK[fail_on]

    def blocks(finding: Finding) -> bool:
        if finding.category == "secret":
            return not allow_secrets  # a leaked secret fails the build unless allowed
        return SEVERITY_RANK[finding.severity] >= limit

    for name, analysed in results.items():
        outcome.blocking += sum(1 for f in analysed.findings if blocks(f))
        actions = build_actions(sort_findings(analysed.findings))
        outcome.reports.append(ReportResult(name, analysed, actions))
    outcome.code = FAIL if outcome.blocking else PASS
    return outcome


def _overview(report: ReportResult) -> str:
    a = report.analysis
    return overview(a.scanner, a.raw_total, a.findings)


def render_text(outcome: Outcome) -> str:
    if outcome.code == ERROR:
        lines = [
            "RESULT: ERROR",
            "The check could not be completed, so it cannot say the code is clean.",
            *(f"- {line}" for line in outcome.errors),
        ]
        return "\n".join(lines)
    lines = [
        "RESULT: FAIL" if outcome.code == FAIL else "RESULT: PASS",
        f"Policy: {outcome.policy}",
        *([f"Required scanners: {', '.join(outcome.required)}."] if outcome.required else []),
        f"Reports checked: {len(outcome.reports)}. Blocking findings: {outcome.blocking}.",
    ]
    for report in outcome.reports:
        lines += ["", f"{report.name} ({report.analysis.scanner}): {_overview(report)}"]
        for action in report.actions[:MAX_ACTIONS_PER_REPORT]:
            lines.append(f"  - [{_PRIORITY_LABEL[action['priority']]}] {action['action']}")
        if len(report.actions) > MAX_ACTIONS_PER_REPORT:
            lines.append(f"  - ...and {len(report.actions) - MAX_ACTIONS_PER_REPORT} more actions.")
    return "\n".join(lines)


def _md(text: str) -> str:
    """Escape Markdown so scanned text cannot make links, images, tags or tables."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def render_markdown(outcome: Outcome) -> str:
    word = _RESULT_WORD[outcome.code].upper()
    lines = [f"## Security check: {word}", ""]
    if outcome.code == ERROR:
        lines.append("The check could not be completed, so it cannot say the code is clean.")
        lines += [f"- {_md(line)}" for line in outcome.errors]
        return "\n".join(lines) + "\n"
    lines.append(f"Policy: {_md(outcome.policy)}")
    if outcome.required:
        lines += ["", f"Required scanners: {_md(', '.join(outcome.required))}."]
    lines.append("")
    lines.append(f"Reports checked: {len(outcome.reports)}. Blocking findings: {outcome.blocking}.")
    for report in outcome.reports:
        lines += ["", f"### {_md(report.name)} ({_md(report.analysis.scanner)})", ""]
        lines.append(_md(_overview(report)))
        lines.append("")
        for action in report.actions[:MAX_ACTIONS_PER_REPORT]:
            lines.append(f"- **{_PRIORITY_LABEL[action['priority']]}:** {_md(action['action'])}")
        if len(report.actions) > MAX_ACTIONS_PER_REPORT:
            lines.append(f"- ...and {len(report.actions) - MAX_ACTIONS_PER_REPORT} more actions.")
    return "\n".join(lines) + "\n"


def render_json(outcome: Outcome) -> str:
    data = {
        "schema_version": JSON_SCHEMA_VERSION,
        "result": _RESULT_WORD[outcome.code],
        "exit_code": outcome.code,
        "policy": {
            "fail_on": outcome.fail_on,
            "allow_secrets": outcome.allow_secrets,
            "required": list(outcome.required),
        },
        "blocking_findings": outcome.blocking,
        "reports": [
            {
                "name": report.name,
                "scanner": report.analysis.scanner,
                "overview": _overview(report),
                "counts": count_findings(report.analysis.findings),
                "actions": report.actions,
                "findings": [
                    present(f, detail="summary") for f in sort_findings(report.analysis.findings)
                ],
            }
            for report in outcome.reports
        ],
        "errors": outcome.errors,
    }
    return json.dumps(data, indent=2) + "\n"


def _write_outputs(outcome: Outcome, summary: str | None, json_file: str | None) -> list[str]:
    """Write the optional files. Returns problems, never raises."""
    problems: list[str] = []
    try:
        if summary:
            with Path(summary).expanduser().open("a", encoding="utf-8") as handle:
                handle.write(render_markdown(outcome))
    except OSError:
        problems.append("The summary file could not be written.")
    try:
        if json_file:
            Path(json_file).expanduser().write_text(render_json(outcome), encoding="utf-8")
    except OSError:
        problems.append("The JSON file could not be written.")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="devsecops-assistant check",
        description="Read scan reports in a folder and tell the pipeline to pass or fail.",
    )
    parser.add_argument("folder", help="folder that holds the report files (.json)")
    parser.add_argument(
        "--fail-on",
        type=str.upper,
        choices=SEVERITIES,
        default="HIGH",
        metavar="SEVERITY",
        help="fail when a finding is at or above this severity: "
        + ", ".join(s.lower() for s in SEVERITIES)
        + " (default: high)",
    )
    parser.add_argument(
        "--allow-secrets",
        action="store_true",
        help="do not fail the build because of leaked secrets (they are still reported). "
        "By default any secret fails the build.",
    )
    parser.add_argument(
        "--require",
        metavar="SCANNERS",
        help="comma-separated scanners that must have a report, for example "
        "trivy,gitleaks. A missing report is an error, so a pipeline that stops "
        "running a scanner cannot pass.",
    )
    parser.add_argument(
        "--summary",
        metavar="FILE",
        help="add a Markdown summary to FILE (for example $GITHUB_STEP_SUMMARY)",
    )
    parser.add_argument("--json", metavar="FILE", help="write the result to FILE as JSON")
    args = parser.parse_args(argv)

    outcome = _evaluate(args.folder, args.fail_on, args.allow_secrets, args.require)
    problems = _write_outputs(outcome, args.summary, args.json)
    if problems:
        outcome = Outcome(
            code=ERROR,
            fail_on=outcome.fail_on,
            allow_secrets=outcome.allow_secrets,
            errors=[*outcome.errors, *problems],
        )
    print(render_text(outcome))
    return outcome.code
