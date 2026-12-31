"""Reading SARIF reports (Semgrep, Checkov, zizmor) into the common finding shape.

SARIF is a format, not a scanner. The tool that made the file names itself inside it,
and we only accept names on our fixed list in registry.SCANNERS (decision 0003).
Anything else is an error, never an empty "clean" result (decision 0006).

Trust rules, as for every reader:
  * Only a few named fields are copied: rule id, location, level or score, and the
    message. Code snippets, fixes, help text and fingerprints are never copied.
  * The message is scanner-supplied free text. It is cleaned, length-limited and
    kept in `title`, which is shown only as labelled `scanner_text` (decision 0004).
  * A scan that did not finish, or a report that does not list its results, is an
    error. An unfinished scan has few results, and that must not read as "clean".
"""

from __future__ import annotations

from typing import Any

from ..findings import Finding
from ..registry import SCANNERS
from .common import ReportError, clean_text

# The tool name that `devsecops-assistant check --sarif` writes into its own files.
OWN_TOOL_NAME = "devsecops-assistant"
_NAME_SHOWN_MAX = 40

_LEVEL_SEVERITY = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
_DEFAULT_LEVEL = "warning"  # what the SARIF format says when nothing is stated

# zizmor rates each finding itself and says so in a property (decision 0018). Its own
# rating is more exact than the SARIF level, which only has three steps. It has no
# "critical" step, and an unknown word is ignored, never guessed.
_ZIZMOR_RATING_KEY = "zizmor/severity"
_ZIZMOR_RATING = {"informational": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}


def matches(data: Any) -> bool:
    """Does this parsed JSON look like a SARIF 2.1.0 report?"""
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        return False
    return data.get("version") == "2.1.0" or "sarif" in str(data.get("$schema", "")).lower()


def _supported() -> str:
    return ", ".join(sorted(n for info in SCANNERS.values() for n in info.sarif_tool_names))


def _runs(data: Any) -> list[dict[str, Any]]:
    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, list) or not runs:
        raise ReportError("This SARIF report has no runs, so it does not say what was scanned.")
    if not all(isinstance(run, dict) for run in runs):
        raise ReportError("This SARIF report is malformed: a run is not an object.")
    return runs


def _driver(run: dict[str, Any]) -> dict[str, Any]:
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    name = driver.get("name") if isinstance(driver, dict) else None
    if not isinstance(name, str) or not name.strip():
        raise ReportError("This SARIF report does not say which tool made it.")
    return driver  # type: ignore[return-value]


def _scanner_for(tool_name: str) -> str:
    lowered = " ".join(tool_name.lower().split())
    if lowered == OWN_TOOL_NAME or lowered.startswith(OWN_TOOL_NAME + " "):
        raise ReportError(
            "This SARIF file was written by the assistant itself: it is its own output, "
            "not a scanner report. Write --sarif output outside the reports folder."
        )
    for name, info in SCANNERS.items():
        for known in info.sarif_tool_names:
            if lowered == known or lowered.startswith(known + " "):
                return name
    shown = clean_text(tool_name)[:_NAME_SHOWN_MAX]
    raise ReportError(
        f"This SARIF report was made by {shown}, which is not on the scanner list. "
        f"Supported: {_supported()}."
    )


def identify(data: Any) -> str:
    """The scanner (a key of registry.SCANNERS) that made this SARIF report."""
    scanners = {_scanner_for(str(_driver(run)["name"])) for run in _runs(data)}
    if len(scanners) > 1:
        raise ReportError(
            "This SARIF report holds results from more than one tool. "
            "Save each tool's report as its own file."
        )
    return scanners.pop()


def _check_finished(run: dict[str, Any]) -> None:
    invocations = run.get("invocations")
    if invocations is None:
        return  # some tools (Checkov) write none
    if not isinstance(invocations, list):
        raise ReportError("This SARIF report is malformed: invocations is not a list.")
    for invocation in invocations:
        if isinstance(invocation, dict) and invocation.get("executionSuccessful") is False:
            raise ReportError(
                "The scan did not finish successfully, so this report cannot be trusted. "
                "Fix the scanner step and run it again."
            )


def _score(properties: Any) -> float | None:
    """A security-severity score from 0 to 10, or None if there is no usable one."""
    if not isinstance(properties, dict):
        return None
    raw = properties.get("security-severity")
    if isinstance(raw, bool) or not isinstance(raw, str | int | float):
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if 0 <= value <= 10 else None  # also rejects nan and infinity


def _severity_from_score(score: float) -> str:
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def _rule_for(item: dict[str, Any], rules: list[dict[str, Any]], rule_id: str) -> dict[str, Any]:
    index = item.get("ruleIndex")
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(rules):
        return rules[index]
    for rule in rules:
        if rule.get("id") == rule_id:
            return rule
    return {}


def _tool_rating(scanner: str, item: dict[str, Any]) -> str | None:
    """The severity a tool states in its own property, for the tools that do (zizmor)."""
    if scanner != "zizmor":
        return None
    properties = item.get("properties")
    raw = properties.get(_ZIZMOR_RATING_KEY) if isinstance(properties, dict) else None
    return _ZIZMOR_RATING.get(raw.strip().lower()) if isinstance(raw, str) else None


def _severity(item: dict[str, Any], rule: dict[str, Any], scanner: str) -> str:
    score = _score(item.get("properties"))
    if score is None:
        score = _score(rule.get("properties"))
    if score is not None:
        return _severity_from_score(score)
    rated = _tool_rating(scanner, item)
    if rated is not None:
        return rated
    level = item.get("level")
    if level is None:
        default = rule.get("defaultConfiguration")
        level = default.get("level") if isinstance(default, dict) else None
    if level is None:
        level = _DEFAULT_LEVEL
    return _LEVEL_SEVERITY.get(level, "UNKNOWN") if isinstance(level, str) else "UNKNOWN"


def _location(item: dict[str, Any]) -> tuple[str, int | None]:
    locations = item.get("locations")
    for entry in locations if isinstance(locations, list) else []:
        physical = entry.get("physicalLocation") if isinstance(entry, dict) else None
        if not isinstance(physical, dict):
            continue
        artifact = physical.get("artifactLocation")
        uri = artifact.get("uri") if isinstance(artifact, dict) else None
        if not isinstance(uri, str) or not uri.strip():
            continue
        if uri.lower().startswith("file://"):
            uri = uri[len("file://") :]
        region = physical.get("region")
        line = region.get("startLine") if isinstance(region, dict) else None
        if not isinstance(line, int) or isinstance(line, bool) or line <= 0:
            line = None
        return clean_text(uri), line
    return "", None


def _title(item: dict[str, Any], rule: dict[str, Any]) -> str:
    message = item.get("message")
    text = message.get("text") if isinstance(message, dict) else None
    if isinstance(text, str) and text.strip():
        return text
    short = rule.get("shortDescription")
    return short.get("text", "") if isinstance(short, dict) else ""


def _suppression(item: dict[str, Any]) -> tuple[bool, str]:
    """(suppressed, justification). Only a clear acceptance counts as suppressed."""
    suppressions = item.get("suppressions")
    if not isinstance(suppressions, list):
        return False, ""
    for s in suppressions:
        if (
            isinstance(s, dict)
            and s.get("kind") in ("inSource", "external")
            and s.get("status") in (None, "accepted")
        ):
            note = s.get("justification")
            return True, note if isinstance(note, str) else ""
    return False, ""


def _rule_id(item: dict[str, Any]) -> str:
    rule_id = item.get("ruleId")
    if isinstance(rule_id, str) and rule_id.strip():
        return rule_id
    nested = item.get("rule")
    nested_id = nested.get("id") if isinstance(nested, dict) else None
    return nested_id if isinstance(nested_id, str) and nested_id.strip() else "unknown"


def parse(data: Any) -> list[Finding]:
    """SARIF report (parsed JSON) -> findings in the common shape."""
    scanner = identify(data)
    category = SCANNERS[scanner].category
    findings: list[Finding] = []
    for run in _runs(data):
        _check_finished(run)
        results = run.get("results")
        if not isinstance(results, list):
            raise ReportError(
                "This SARIF report has no list of results, so it does not say what the tool found."
            )
        driver = _driver(run)
        raw_rules = driver.get("rules")
        # Keep a placeholder for odd entries so that ruleIndex still points at the right rule.
        rules = (
            [r if isinstance(r, dict) else {} for r in raw_rules]
            if isinstance(raw_rules, list)
            else []
        )
        for item in results:
            if not isinstance(item, dict):
                raise ReportError("This SARIF report is malformed: a result is not an object.")
            suppressed, justification = _suppression(item)
            rule_id = _rule_id(item)
            rule = _rule_for(item, rules, rule_id)
            path, line = _location(item)
            findings.append(
                Finding(
                    scanner=scanner,
                    category=category,
                    severity=_severity(item, rule, scanner),
                    id=rule_id,
                    location=f"{path}:{line}" if path and line else path,
                    title=_title(item, rule),
                    # The engineer can always change their own code or configuration.
                    fix_available=True,
                    details={"file": path, "line": line},
                    # Kept, not dropped: the check lists them so a reviewer can see them.
                    suppression="inline" if suppressed else "",
                    justification=justification if suppressed else "",
                )
            )
    return findings
