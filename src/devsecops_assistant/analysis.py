"""The one engine behind both the assistant (get_findings) and the pipeline (check).

Reading a report, advising one fixing version per package and merging repeated
findings are done here, once. Priority and wording stay in code (decision 0001).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import adapters
from . import waivers as waiver_rules
from .findings import Finding
from .rollup import merge_findings
from .scanners import trivy


@dataclass(frozen=True)
class Analysis:
    scanner: str
    raw_total: int  # results as the scanner reported them
    findings: list[Finding]  # repeats merged, one fixing version per package
    upgrades: list[dict[str, Any]]  # the suggested upgrade table (Trivy vulnerabilities)
    # Accepted findings (decision 0015). They never block, and the check always lists them.
    suppressed: list[Finding] = field(default_factory=list)  # suppressed in code
    waived: list[tuple[Finding, waiver_rules.Waiver]] = field(default_factory=list)
    refused: list[tuple[Finding, waiver_rules.Waiver, str]] = field(default_factory=list)


def analyze_report(
    path: Path,
    enabled: frozenset[str],
    *,
    honor_inline: bool = True,
    waivers: list[waiver_rules.Waiver] | None = None,
) -> Analysis:
    """Read one report and return its merged findings, or raise ReportError.

    Findings suppressed in code are set aside (listed, not counted) unless honor_inline
    is False. Findings covered by one of the given, still valid waivers are set aside
    too, except secrets and CRITICAL findings the waiver may not cover.
    """
    scanner, read = adapters.read_findings(path, enabled)
    suppressed = [f for f in read if f.suppression] if honor_inline else []
    items = [f for f in read if not (honor_inline and f.suppression)]
    items = [replace(f, suppression="", justification="") if f.suppression else f for f in items]
    waived: list[tuple[Finding, waiver_rules.Waiver]] = []
    refused: list[tuple[Finding, waiver_rules.Waiver, str]] = []
    kept: list[Finding] = []
    for f in items:
        waiver = waiver_rules.match(f, waivers or [])
        if waiver is None:
            kept.append(f)
            continue
        why = waiver_rules.refusal(f, waiver)
        if why:
            refused.append((f, waiver, why))
            kept.append(f)
        else:
            waived.append((f, waiver))
    items = kept
    vulnerabilities = [
        {
            "id": f.id,
            "severity": f.severity,
            "package": f.details.get("package", ""),
            "installed_version": f.details.get("installed_version", ""),
            "fixed_version": f.details.get("fixed_version"),
            "target": f.location,
        }
        for f in items
        if f.category == "vulnerability"
    ]
    upgrades = trivy.suggest_upgrades(vulnerabilities, limit=max(len(vulnerabilities), 1))
    by_package = {
        (u["target"], u["package"], u["installed_version"]): u
        for u in upgrades
        if u["status"] == "ok"
    }
    # Every finding recommends the one version that fixes its whole package.
    tuned = []
    for f in items:
        upgrade = by_package.get(
            (f.location, f.details.get("package", ""), f.details.get("installed_version", ""))
        )
        if f.category == "vulnerability" and upgrade and f.fix_available:
            details = {
                **f.details,
                "recommended_version": upgrade["suggested_version"],
                "covered_findings": upgrade["fixes_total"],
                "major_version_change": upgrade["major_version_change"],
            }
            f = replace(f, details=details)
        tuned.append(f)
    return Analysis(
        scanner=scanner,
        raw_total=len(tuned),
        findings=merge_findings(tuned),  # the same issue in several places counts once
        upgrades=upgrades,
        suppressed=suppressed,
        waived=waived,
        refused=refused,
    )
