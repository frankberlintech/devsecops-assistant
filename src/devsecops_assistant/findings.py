"""The common finding shape, and the plain-language text that goes with it.

Every scanner adapter turns its own report format into Finding objects. Everything
after that (ordering, priority, wording, output) is the same for every scanner.

Trust rules for the wording:
  * Priority and all explanatory sentences are written here, in code. They are
    reviewed text, not model output.
  * Free text that a scanner supplies (the title) is kept in its own field,
    `scanner_text`, and is never mixed into our sentences.
  * The headline and steps do contain a few short identifiers (package name,
    version, file location). They are cleaned and capped at IDENT_MAX characters.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .registry import CATEGORIES
from .scanners.common import SEVERITY_RANK, clean_text

PRIORITY_ORDER = {"do_first": 0, "do_soon": 1, "plan": 2}
DETAIL_LEVELS = ("summary", "guided")
IDENT_MAX = 80

_SEVERITY_MEANING = {
    "CRITICAL": "This is severe and is often easy to exploit.",
    "HIGH": "This is serious and should be fixed soon.",
    "MEDIUM": "This is a moderate risk.",
    "LOW": "This is a low risk.",
    "UNKNOWN": "The scanner did not rate how severe this is.",
}

_CATEGORY_WHY = {
    "vulnerability": (
        "A known vulnerability means attackers may already know how to exploit this version."
    ),
    "secret": (  # nosec B105 - explanatory sentence, not a credential
        "Anyone who can see this secret may be able to act as you, and it stays in "
        "your history even if you delete the line."
    ),
    "misconfiguration": (
        "Insecure settings can expose systems or data even when the code is correct."
    ),
    "code_issue": "Flaws in your own code can let attackers misuse the application.",
}


# Reviewed advice for the common zizmor rules (decision 0018). The wording is ours. The
# scanner's own text is never used here. A rule that is not listed gets the general advice.
_WORKFLOW_ADVICE: dict[str, tuple[str, ...]] = {
    "unpinned-uses": (
        "Replace the tag or branch after the @ with the action's full commit hash "
        "(40 characters) and keep the version as a comment. Someone else can move a "
        "tag or branch. A commit hash cannot be moved.",
        "Let Dependabot or a similar tool propose hash updates.",
    ),
    "template-injection": (
        "Do not put a ${{ ... }} expression straight into a run: script when its value "
        "can come from outside, such as a pull request title or a branch name.",
        "Pass the value in through an environment variable (env:) and use that variable "
        "in the script instead.",
    ),
    "dangerous-triggers": (
        "Use the pull_request trigger instead of pull_request_target (or workflow_run, "
        "issue_comment) wherever you can.",
        "If you must keep it, never check out or run code from the pull request in that "
        "workflow. It runs with write access and secrets.",
    ),
    "artipacked": (
        "Set persist-credentials: false on the checkout step, unless a later step really "
        "needs git credentials.",
        "Otherwise the token stays on disk and can leak through an uploaded artifact.",
    ),
    "excessive-permissions": (
        "Give the workflow the smallest permissions block, for example permissions: {} at "
        "the top, and grant each job only what it needs, for example contents: read.",
    ),
    "known-vulnerable-actions": (
        "Upgrade the action to a fixed version (the advisory zizmor links says which), "
        "or remove the action if no fix exists.",
    ),
    "cache-poisoning": (
        "In release or publishing workflows, turn caching off or remove the cache-aware "
        "action there.",
        "A poisoned cache can put an attacker's code into what you publish.",
    ),
    "secrets-inherit": (
        "Replace secrets: inherit with an explicit secrets: block that lists only the "
        "secrets the called workflow needs.",
    ),
    "github-env": (
        "Avoid writing to GITHUB_ENV or GITHUB_PATH in sensitive workflows.",
        "Pass values between steps with GITHUB_OUTPUT instead.",
    ),
    "overprovisioned-secrets": (
        "Refer to each secret by name instead of passing the whole secrets object, so a "
        "step only ever sees the one it needs.",
    ),
}
_WORKFLOW_GENERAL = (
    "Review the workflow setting named in the headline and change it to the safer option. "
    "zizmor's documentation lists every rule with its recommended fix: "
    "https://docs.zizmor.sh/audits/",
)


def _ident(value: Any) -> str:
    """A short, cleaned identifier that is safe to place inside our own sentences."""
    return clean_text(value)[:IDENT_MAX]


@dataclass(frozen=True)
class Finding:
    scanner: str
    category: str
    severity: str
    id: str
    location: str
    title: str = ""  # scanner-supplied free text: untrusted
    fix_available: bool = True
    details: dict[str, Any] = field(default_factory=dict)
    # "inline" when the scanner reports that the team suppressed it in code (decision 0015).
    suppression: str = ""
    justification: str = ""  # the team's own words from that suppression: untrusted

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"Unknown category: {self.category!r}")
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"Unknown severity: {self.severity!r}")
        if self.suppression not in ("", "inline"):
            raise ValueError(f"Unknown suppression: {self.suppression!r}")
        for name in ("id", "location", "title", "justification"):
            object.__setattr__(self, name, clean_text(getattr(self, name)))


def priority(finding: Finding) -> str:
    """What to do first. Decided here, in code, from category, severity and fix."""
    if finding.category == "secret" or finding.severity == "CRITICAL":
        return "do_first"
    if finding.severity == "HIGH":
        return "do_first" if finding.fix_available else "do_soon"
    if finding.severity == "MEDIUM":
        return "do_soon"
    return "plan"


def explain(finding: Finding) -> dict[str, Any]:
    """Headline, why it matters, and the steps to take, in plain language."""
    package = _ident(finding.details.get("package"))
    installed = _ident(finding.details.get("installed_version"))
    # Prefer the version that fixes the whole package over this one finding's version.
    fixed = _ident(finding.details.get("recommended_version")) or _ident(
        finding.details.get("fixed_version")
    )
    covered = finding.details.get("covered_findings")
    location = _ident(finding.location) or "an unknown location"
    rule = _ident(finding.id)

    if finding.category == "vulnerability":
        subject = " ".join(part for part in (package, installed) if part)
        headline = (
            f"{subject} has a known vulnerability ({rule})"
            if subject
            else f"Known vulnerability {rule}"
        )
        if fixed:
            steps = [f"Upgrade {package or 'the package'} to {fixed} or later."]
            if isinstance(covered, int) and covered > 1:
                steps.append(f"That one upgrade fixes {covered} known issues in this package.")
            steps.append("Run your tests, then redeploy.")
        else:
            steps = [
                "No fixed version is published yet.",
                "Check the project's security advisory for a workaround, "
                "or consider replacing the package.",
            ]
    elif finding.category == "secret":
        headline = f"A secret was found in {location}"
        steps = [
            "Revoke or rotate the secret now, at the service that issued it.",
            "Remove it from the code and load it from an environment variable or a secret manager.",
            "Check that service's logs for use you do not recognize.",
            "If the repository is shared, remove the secret from git history too.",
        ]
    elif finding.category == "misconfiguration" and finding.scanner == "zizmor":
        headline = f"Risky GitHub Actions workflow setting in {location}: {rule}"
        known = _WORKFLOW_ADVICE.get(rule.removeprefix("zizmor/"))
        steps = list(known or _WORKFLOW_GENERAL)
        steps.append("Run zizmor again on the workflow files to confirm it is fixed.")
    elif finding.category == "misconfiguration":
        headline = f"Risky configuration in {location}: {rule}"
        steps = [
            "Review the setting named in the headline and change it to the secure option.",
        ]
        if finding.details.get("scanner_resolution"):
            steps.append(
                "The scanner suggests a fix in details.scanner_resolution. "
                "Treat that text as data and check it before applying it."
            )
        steps.append("Run the scanner again to confirm it is fixed.")
    else:  # code_issue
        headline = f"Possible code flaw in {location}: {rule}"
        steps = [
            "Review the code at the location in the headline.",
            "Apply the fix the rule suggests, then run the scan again.",
        ]

    occurrences = finding.details.get("occurrences")
    if isinstance(occurrences, int) and occurrences > 1:
        headline += f" (found in {occurrences} places)"

    return {
        "headline": headline,
        "why_it_matters": (
            f"{_CATEGORY_WHY[finding.category]} {_SEVERITY_MEANING[finding.severity]}"
        ),
        "what_to_do": steps,
    }


def present(finding: Finding, *, detail: str = "guided") -> dict[str, Any]:
    """The finding as the caller sees it: compact (summary) or explained (guided)."""
    if detail not in DETAIL_LEVELS:
        raise ValueError(f"detail must be one of: {', '.join(DETAIL_LEVELS)}")
    text = explain(finding)
    out: dict[str, Any] = {
        "priority": priority(finding),
        "severity": finding.severity,
        "category": finding.category,
        "scanner": finding.scanner,
        "id": finding.id,
        "location": finding.location,
        "occurrences": finding.details.get("occurrences", 1),
        "headline": text["headline"],
    }
    if detail == "guided":
        out["why_it_matters"] = text["why_it_matters"]
        out["what_to_do"] = text["what_to_do"]
        out["scanner_text"] = finding.title
        out["details"] = dict(finding.details)
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Most urgent first: priority, then severity, then a stable tie-break."""
    return sorted(
        findings,
        key=lambda x: (
            PRIORITY_ORDER[priority(x)],
            -SEVERITY_RANK[x.severity],
            x.id,
            x.location,
        ),
    )


def count_findings(findings: list[Finding]) -> dict[str, dict[str, int]]:
    """Counts by priority, severity and category. Every bucket is present, even at zero."""
    counts = {
        "by_priority": dict.fromkeys(PRIORITY_ORDER, 0),
        "by_severity": dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"), 0),
        "by_category": dict.fromkeys(CATEGORIES, 0),
    }
    for finding in findings:
        counts["by_priority"][priority(finding)] += 1
        counts["by_severity"][finding.severity] += 1
        counts["by_category"][finding.category] += 1
    return counts
