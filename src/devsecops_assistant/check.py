"""`devsecops-assistant check <folder>`: the tool as a step in a CI pipeline.

It reads every report file in a folder with the same engine the assistant uses,
prints a short summary, and tells the pipeline what to do through its exit code:

    0  nothing at or above the chosen severity
    1  findings at or above it
    2  something could not be trusted: a report was unreadable, unknown, too large,
       switched off or missing, or the setup was wrong

An error is never reported as clean (decision 0006). The command needs no settings
file and no model, writes no audit log, and prints only our own reviewed wording
(never the scanner's free text, never secret values).
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from .analysis import Analysis, analyze_report
from .findings import Finding, sort_findings
from .registry import parse_enabled
from .rollup import build_actions, overview
from .scanners.common import SEVERITY_RANK, ReportError, clean_text, resolve_report

PASS, FAIL, ERROR = 0, 1, 2
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_ACTIONS_PER_REPORT = 5
_PRIORITY_LABEL = {"do_first": "Do first", "do_soon": "Do soon", "plan": "Plan"}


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


def _print_errors(errors: list[str]) -> int:
    print("RESULT: ERROR")
    print("The check could not be completed, so it cannot say the code is clean.")
    for line in errors:
        print(f"- {line}")
    return ERROR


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
    args = parser.parse_args(argv)

    try:
        enabled = parse_enabled(os.environ.get("ENABLED_SCANNERS"))
    except ValueError as error:
        return _print_errors([f"Setup problem: {error}"])

    folder = Path(args.folder).expanduser()
    if not folder.is_dir():
        return _print_errors(["The folder was not found, or is not a folder."])

    results, errors = _read_folder(folder.resolve(), enabled)
    if errors:
        return _print_errors(errors)

    limit = SEVERITY_RANK[args.fail_on]

    def blocks(finding: Finding) -> bool:
        if finding.category == "secret":
            return not args.allow_secrets  # a leaked secret fails the build unless allowed
        return SEVERITY_RANK[finding.severity] >= limit

    blocking = sum(1 for analysed in results.values() for f in analysed.findings if blocks(f))
    verdict = FAIL if blocking else PASS
    print("RESULT: FAIL" if verdict else "RESULT: PASS")
    policy = f"Policy: fail when any finding is {args.fail_on} or above"
    if args.allow_secrets:
        policy += " (secrets do not fail the build because --allow-secrets was given)."
    else:
        policy += ", and when any secret is found."
    print(policy)
    print(f"Reports checked: {len(results)}. Blocking findings: {blocking}.")
    for name, analysed in results.items():
        print()
        print(
            f"{name} ({analysed.scanner}): "
            f"{overview(analysed.scanner, analysed.raw_total, analysed.findings)}"
        )
        actions = build_actions(sort_findings(analysed.findings))
        for action in actions[:MAX_ACTIONS_PER_REPORT]:
            print(f"  - [{_PRIORITY_LABEL[action['priority']]}] {action['action']}")
        if len(actions) > MAX_ACTIONS_PER_REPORT:
            print(f"  - ...and {len(actions) - MAX_ACTIONS_PER_REPORT} more actions.")
    return verdict
