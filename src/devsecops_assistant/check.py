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

Optional files: --summary appends Markdown (for a CI job summary page), --json writes
a machine-readable result, and --sarif writes the findings in SARIF 2.1.0 (for GitHub's
Security tab). All are built from the same result as the screen. A SARIF file is never
written when the check errors, because an empty one would read as "nothing found".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import waivers as waiver_rules
from .analysis import Analysis, analyze_report
from .findings import Finding, count_findings, explain, present, priority, sort_findings
from .registry import SCANNERS, parse_enabled
from .rollup import build_actions, overview
from .scanners.common import SEVERITY_RANK, ReportError, clean_text, resolve_report

PASS, FAIL, ERROR = 0, 1, 2
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_ACTIONS_PER_REPORT = 5
JSON_SCHEMA_VERSION = 1
WARN_DAYS = waiver_rules.WARN_DAYS
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_MAX_RESULTS = 5000  # GitHub keeps the top 5,000 results of a run, by severity
SARIF_FINGERPRINT = "devsecopsAssistant/v1"
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}  # the rest: note
# GitHub's bands: over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "2.0"}
_CATEGORY_NAME = {
    "vulnerability": "Known vulnerability",
    "secret": "Leaked secret",
    "misconfiguration": "Risky configuration",
    "code_issue": "Possible code flaw",
}
_LINE_SUFFIX = re.compile(r"[0-9]{1,9}")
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
    expired: list[waiver_rules.Waiver] = field(default_factory=list)  # ended: counts again
    unused: list[waiver_rules.Waiver] = field(default_factory=list)  # matched no finding
    expiring: list[waiver_rules.Waiver] = field(default_factory=list)  # in use, ends soon

    @property
    def policy(self) -> str:
        text = f"fail when any finding is {self.fail_on} or above"
        if self.allow_secrets:
            return text + " (secrets do not fail the build because --allow-secrets was given)."
        return text + ", and when any secret is found."


def _read_folder(
    folder: Path,
    enabled: frozenset[str],
    honor_inline: bool = True,
    waivers: list[waiver_rules.Waiver] | None = None,
) -> tuple[dict[str, Analysis], list[str]]:
    """Read every .json and .sarif file. Anything that cannot be trusted becomes an error line."""
    results: dict[str, Analysis] = {}
    errors: list[str] = []
    try:
        entries = sorted(entry.name for entry in folder.iterdir())
    except OSError:
        return results, ["The folder could not be read."]
    names = [name for name in entries if name.lower().endswith((".json", ".sarif"))]
    if not names:
        return results, ["No reports (.json or .sarif files) found in the folder."]
    for name in names:
        try:
            path = resolve_report(folder, name)
            results[name] = analyze_report(
                path, enabled, honor_inline=honor_inline, waivers=waivers
            )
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
    folder_arg: str,
    fail_on: str,
    allow_secrets: bool,
    require: str | None = None,
    waivers_file: str | None = None,
    strict_suppressions: bool = False,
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

    active: list[waiver_rules.Waiver] = []
    all_waivers: list[waiver_rules.Waiver] = []
    now = waiver_rules.today()
    if waivers_file is not None:
        try:
            all_waivers = waiver_rules.load_waivers(waivers_file)
        except waiver_rules.WaiverError as error:
            outcome.errors = [f"Waiver file: {error}"]
            return outcome
        active, outcome.expired = waiver_rules.split_expired(all_waivers, now)

    results, errors = _read_folder(
        folder.resolve(), enabled, honor_inline=not strict_suppressions, waivers=active
    )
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
    matched = {
        w
        for analysed in results.values()
        for w in [*(w for _, w in analysed.waived), *(w for _, w, _ in analysed.refused)]
    }
    outcome.unused = [w for w in active if w not in matched]
    used = {w for analysed in results.values() for _, w in analysed.waived}
    outcome.expiring = [w for w in active if w in used and (w.expires - now).days <= WARN_DAYS]
    outcome.code = FAIL if outcome.blocking else PASS
    return outcome


def _overview(report: ReportResult) -> str:
    a = report.analysis
    return overview(a.scanner, a.raw_total, a.findings)


def _short(value: str) -> str:
    return clean_text(value)[:80]


def _until(day: date) -> str:
    return day.isoformat()


def accepted_sections(outcome: Outcome) -> list[tuple[str, list[str]]]:
    """Everything that was accepted or set aside, as (heading, lines), in our own words.

    Only identifiers and the team's own waiver text appear here. The text a scanner
    wrote, including a suppression's justification, stays out (decision 0004).
    """
    waived = [
        f"{_short(f.scanner)} {_short(f.id)} in {_short(f.location)}. "
        f"Owner: {_short(w.owner)}. Expires: {_until(w.expires)}. Reason: {_short(w.reason)}"
        for r in outcome.reports
        for f, w in r.analysis.waived
    ]
    suppressed = [
        f"{_short(f.scanner)} {_short(f.id)} in {_short(f.location)} "
        f"({'a justification was given' if f.justification else 'no justification given'})"
        for r in outcome.reports
        for f in r.analysis.suppressed
    ]
    refused = [
        f"{_short(f.scanner)} {_short(f.id)} in {_short(f.location)}: {why}, so it still counts."
        for r in outcome.reports
        for f, _, why in r.analysis.refused
    ]
    notes = (
        [
            f"Expired: {w.label()} ended on {_until(w.expires)}, so it counts again."
            for w in outcome.expired
        ]
        + [f"Ends soon: {w.label()} expires on {_until(w.expires)}." for w in outcome.expiring]
        + [
            f"Matched nothing: {w.label()}. If the finding is fixed, remove the waiver."
            for w in outcome.unused
        ]
    )
    sections = [
        (f"Waived ({len(waived)}). These do not block the build:", waived),
        (f"Suppressed in code ({len(suppressed)}). These do not block the build:", suppressed),
        (f"Waivers not applied ({len(refused)}):", refused),
        (f"Waiver notes ({len(notes)}):", notes),
    ]
    return [(heading, lines) for heading, lines in sections if lines]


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
    for heading, entries in accepted_sections(outcome):
        lines += ["", heading, *(f"  - {entry}" for entry in entries)]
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
    for heading, entries in accepted_sections(outcome):
        lines += ["", f"### {_md(heading)}", "", *(f"- {_md(entry)}" for entry in entries)]
    return "\n".join(lines) + "\n"


def _accepted_json(outcome: Outcome) -> dict[str, Any]:
    """The accepted findings for the JSON file. Empty when there is nothing to show."""

    def where(report: ReportResult, f: Finding) -> dict[str, Any]:
        return {
            "report": report.name,
            "scanner": f.scanner,
            "id": f.id,
            "location": f.location,
            "severity": f.severity,
        }

    def waiver(w: waiver_rules.Waiver) -> dict[str, Any]:
        return {
            "scanner": w.scanner,
            "id": w.id,
            "path": w.path,
            "owner": w.owner,
            "reason": w.reason,
            "created": _until(w.created),
            "expires": _until(w.expires),
        }

    data: dict[str, Any] = {
        "waived": [
            {**where(r, f), "waiver": waiver(w)}
            for r in outcome.reports
            for f, w in r.analysis.waived
        ],
        "suppressed_in_code": [
            {
                **where(r, f),
                "justification_given": bool(f.justification),
                # The team's own words, passed on untrusted like any scanner text.
                "scanner_text": f.justification,
            }
            for r in outcome.reports
            for f in r.analysis.suppressed
        ],
        "not_applied": [
            {**where(r, f), "waiver": waiver(w), "why": why}
            for r in outcome.reports
            for f, w, why in r.analysis.refused
        ],
        "expired_waivers": [waiver(w) for w in outcome.expired],
        "expiring_waivers": [waiver(w) for w in outcome.expiring],
        "unused_waivers": [waiver(w) for w in outcome.unused],
    }
    return data if any(data.values()) else {}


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
    accepted = _accepted_json(outcome)
    if accepted:
        data["accepted"] = accepted
    return json.dumps(data, indent=2) + "\n"


def _sarif_path(location: str) -> tuple[str, int | None] | None:
    """A repository-relative path and optional line from a finding's location.

    Scanner output is untrusted, so anything that could point outside the repository
    (absolute paths, `..`, a URL scheme, a drive letter, backslashes) gives None.
    """
    path, line = location, None
    head, separator, tail = location.rpartition(":")
    if separator and _LINE_SUFFIX.fullmatch(tail) and int(tail) > 0:
        path, line = head, int(tail)
    if not path or "\\" in path or ":" in path:
        return None
    # An empty segment also catches absolute paths ("/etc/x") and "a//b".
    if any(part in ("", "..") for part in path.split("/")):
        return None
    return quote(path, safe="/"), line


def _tool_version() -> str:
    try:
        return package_version("devsecops-assistant")
    except PackageNotFoundError:
        return "0+unknown"


def _fingerprint(finding: Finding) -> str:
    parts = (
        finding.scanner,
        finding.category,
        finding.id,
        finding.location,
        str(finding.details.get("package", "")),
        str(finding.details.get("installed_version", "")),
    )
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def render_sarif(outcome: Outcome, max_results: int = SARIF_MAX_RESULTS) -> str:
    """Every finding as SARIF 2.1.0, most urgent first, in our own reviewed wording."""
    every = sort_findings([f for report in outcome.reports for f in report.analysis.findings])
    kept = every[:max_results]

    # Per rule id, the first finding. The list is sorted most urgent first, so that is
    # also the most severe one, and it gives the rule its level and score.
    top: dict[str, Finding] = {}
    for finding in kept:
        top.setdefault(finding.id or "unknown-rule", finding)
    order = list(top)

    rules = []
    for rule_id in order:
        finding = top[rule_id]
        properties: dict[str, Any] = {"tags": ["security", finding.category]}
        if finding.severity in _SARIF_SCORE:
            properties["security-severity"] = _SARIF_SCORE[finding.severity]
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {"text": f"{_CATEGORY_NAME[finding.category]}: {rule_id}"},
                "fullDescription": {"text": explain(finding)["why_it_matters"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(finding.severity, "note")},
                "properties": properties,
            }
        )

    results = []
    without_location = 0
    for finding in kept:
        rule_id = finding.id or "unknown-rule"
        text = explain(finding)
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": order.index(rule_id),
            "level": _SARIF_LEVEL.get(finding.severity, "note"),
            "message": {"text": f"{text['headline']}. {' '.join(text['what_to_do'])}"},
            "properties": {
                "scanner": finding.scanner,
                "category": finding.category,
                "priority": priority(finding),
            },
            "partialFingerprints": {SARIF_FINGERPRINT: _fingerprint(finding)},
        }
        placed = _sarif_path(finding.location)
        if placed is None:
            without_location += 1
        else:
            uri, line = placed
            physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
            if line is not None:
                physical["region"] = {"startLine": line}
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    data = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "devsecops-assistant",
                        "version": _tool_version(),
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "resultsOmitted": len(every) - len(kept),
                    "resultsWithoutLocation": without_location,
                },
            }
        ],
    }
    return json.dumps(data, indent=2) + "\n"


def _write_outputs(
    outcome: Outcome, summary: str | None, json_file: str | None, sarif: str | None = None
) -> list[str]:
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
    try:
        # An error writes no SARIF: an empty file would tell GitHub every alert is fixed.
        if sarif and outcome.code != ERROR:
            Path(sarif).expanduser().write_text(render_sarif(outcome), encoding="utf-8")
    except OSError:
        problems.append("The SARIF file could not be written.")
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
    parser.add_argument(
        "--sarif",
        metavar="FILE",
        help="write every finding to FILE as SARIF 2.1.0 (for GitHub's Security tab). "
        "Nothing is written when the check errors.",
    )
    parser.add_argument(
        "--waivers",
        metavar="FILE",
        help="a TOML file of findings the team has accepted for a limited time. They do not "
        "fail the build, but each one is listed with its reason, owner and expiry.",
    )
    parser.add_argument(
        "--strict-suppressions",
        action="store_true",
        help="count findings that were suppressed in code (nosemgrep, checkov:skip) like any "
        "other finding. By default they do not fail the build, but they are listed.",
    )
    args = parser.parse_args(argv)

    outcome = _evaluate(
        args.folder,
        args.fail_on,
        args.allow_secrets,
        args.require,
        args.waivers,
        args.strict_suppressions,
    )
    problems = _write_outputs(outcome, args.summary, args.json, args.sarif)
    if problems:
        outcome = Outcome(
            code=ERROR,
            fail_on=outcome.fail_on,
            allow_secrets=outcome.allow_secrets,
            errors=[*outcome.errors, *problems],
        )
    print(render_text(outcome))
    return outcome.code
