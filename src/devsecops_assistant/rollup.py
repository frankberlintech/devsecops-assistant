"""Step 2b: fewer, clearer results.

Three jobs, all done in code (never by the model):
  * merge_findings: the same issue found in several places becomes one finding
    that says how many places it was found in.
  * overview: one plain sentence that says what the report adds up to.
  * build_actions: one action per package or per file, instead of one per finding.

Trust rule: everything here is built from our own fields (ids, package names,
versions, file paths, counts). Scanner-supplied titles are never used.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .findings import PRIORITY_ORDER, Finding, _ident, priority
from .scanners.common import SEVERITY_RANK

MAX_LOCATIONS = 5

_PRIORITY_WORDS = {"do_first": "to do first", "do_soon": "to do soon", "plan": "to plan"}


def _secret_file(finding: Finding) -> str:
    return _ident(finding.details.get("file") or finding.location.rsplit(":", 1)[0])


def _merge_key(finding: Finding) -> tuple[Any, ...]:
    if finding.category == "vulnerability":
        return (
            finding.scanner,
            finding.category,
            finding.id,
            finding.details.get("package", ""),
            finding.details.get("installed_version", ""),
        )
    if finding.category == "secret":
        return (finding.scanner, finding.category, finding.id, _secret_file(finding))
    return (finding.scanner, finding.category, finding.id, finding.location)


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Merge repeats. Keeps first-seen order. Does not change the input list."""
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(_merge_key(finding), []).append(finding)

    merged: list[Finding] = []
    for group in groups.values():
        first = group[0]
        if len(group) == 1:
            merged.append(replace(first, details={**first.details, "occurrences": 1}))
            continue
        locations: list[str] = []
        for member in group:
            if member.location not in locations:
                locations.append(member.location)
        details = dict(first.details)
        location = first.location
        if first.category == "secret":
            # One line or commit would be misleading for a group, so show the file.
            details.pop("line", None)
            details.pop("commit", None)
            location = _secret_file(first)
        details["occurrences"] = len(group)
        details["locations"] = locations[:MAX_LOCATIONS]
        merged.append(
            replace(
                first,
                severity=max((m.severity for m in group), key=lambda s: SEVERITY_RANK[s]),
                fix_available=all(m.fix_available for m in group),
                location=location,
                details=details,
            )
        )
    return merged


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def overview(scanner: str, raw_total: int, findings: list[Finding]) -> str:
    """One sentence that says what the report adds up to."""
    name = _ident(scanner)
    if not findings:
        return f"No findings: this {name} report is clean."
    unique = len(findings)
    text = f"Found {_plural(unique, 'issue', 'issues')} in this {name} report"
    repeats = raw_total - unique
    if repeats > 0:
        verb = "was a repeat" if repeats == 1 else "were repeats"
        text += f" ({raw_total} results, {repeats} {verb})"
    counts = dict.fromkeys(PRIORITY_ORDER, 0)
    for finding in findings:
        counts[priority(finding)] += 1
    parts = [f"{n} {_PRIORITY_WORDS[key]}" for key, n in counts.items() if n]
    return f"{text}: {', '.join(parts)}."


def _occurrences(finding: Finding) -> int:
    value = finding.details.get("occurrences")
    return value if isinstance(value, int) and value > 0 else 1


def build_actions(findings: list[Finding]) -> list[dict[str, Any]]:
    """One action per package or file. Most urgent first."""
    groups: dict[tuple[Any, ...], list[Finding]] = {}
    for finding in findings:
        key: tuple[Any, ...]
        if finding.category == "vulnerability":
            key = (
                "vuln",
                finding.location,
                finding.details.get("package", ""),
                finding.details.get("installed_version", ""),
                bool(finding.fix_available),
            )
        elif finding.category == "secret":
            key = ("secret", _secret_file(finding))
        else:
            key = ("single", finding.category, finding.id, finding.location)
        groups.setdefault(key, []).append(finding)

    actions: list[dict[str, Any]] = []
    for key, group in groups.items():
        first = group[0]
        covers = sum(_occurrences(member) for member in group)
        if key[0] == "vuln":
            package = _ident(key[2]) or "the package"
            installed = _ident(key[3])
            version = " ".join(part for part in (package, installed) if part)
            recommended = _ident(first.details.get("recommended_version"))
            if recommended:
                text = f"Upgrade {package} from {installed} to {recommended} or later."
                if not installed:
                    text = f"Upgrade {package} to {recommended} or later."
                if first.details.get("major_version_change") is True:
                    text += (
                        " This is a major version change, so read the release notes "
                        "before upgrading."
                    )
            elif first.fix_available:
                text = (
                    f"Upgrade {package} to the newest fixed version listed in its findings; "
                    "the versions could not be compared automatically."
                )
            else:
                text = (
                    f"No fixed version exists yet for {version}. Check its security "
                    "advisory for a workaround, or consider replacing it."
                )
        elif key[0] == "secret":
            file = _secret_file(first)
            count = covers
            what = "the secret" if count == 1 else f"the {count} secrets"
            text = (
                f"Rotate {what} found in {file} at the service that issued "
                f"{'it' if count == 1 else 'them'}, then remove "
                f"{'it' if count == 1 else 'them'} from the code and from git history."
            )
        elif first.category == "misconfiguration":
            text = f"Change the risky setting {_ident(first.id)} in {_ident(first.location)}."
        else:
            text = f"Review and fix {_ident(first.id)} in {_ident(first.location)}."
        best = min(group, key=lambda m: PRIORITY_ORDER[priority(m)])
        top_severity = max(SEVERITY_RANK[m.severity] for m in group)
        actions.append(
            {
                "priority": priority(best),
                "action": text,
                "covers": covers,
                "_sort": (PRIORITY_ORDER[priority(best)], -top_severity, text),
            }
        )
    actions.sort(key=lambda a: a["_sort"])
    for action in actions:
        del action["_sort"]
    return actions
