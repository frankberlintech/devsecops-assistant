"""The one engine behind both the assistant (get_findings) and the pipeline (check).

Reading a report, advising one fixing version per package and merging repeated
findings are done here, once. Priority and wording stay in code (decision 0001).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import adapters
from .findings import Finding
from .rollup import merge_findings
from .scanners import trivy


@dataclass(frozen=True)
class Analysis:
    scanner: str
    raw_total: int  # results as the scanner reported them
    findings: list[Finding]  # repeats merged, one fixing version per package
    upgrades: list[dict[str, Any]]  # the suggested upgrade table (Trivy vulnerabilities)


def analyze_report(path: Path, enabled: frozenset[str]) -> Analysis:
    """Read one report and return its merged findings, or raise ReportError."""
    scanner, items = adapters.read_findings(path, enabled)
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
    )
