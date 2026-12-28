"""Adapters: one per scanner, each turning that scanner's report into findings.

The report itself tells us which adapter to use. A report from a scanner that has
been switched off is refused with a clear message, and a file that no adapter
recognises is an error, never an empty "clean" result.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .findings import Finding
from .scanners import gitleaks, sarif, trivy
from .scanners.common import ReportError, load_json


@dataclass(frozen=True)
class Adapter:
    name: str
    matches: Callable[[Any], bool]
    parse: Callable[[Any], list[Finding]]
    # For a format shared by many scanners (SARIF): which scanner on the menu made it.
    identify: Callable[[Any], str] | None = None


# One reader per scanner that has its own format, plus one reader for SARIF. Together
# they must cover exactly the scanners on the menu in registry.SCANNERS: a scanner
# either has its own reader here, or names itself in SARIF (registry sarif_tool_names).
ADAPTERS: dict[str, Adapter] = {
    "trivy": Adapter("trivy", trivy.matches, trivy.parse),
    "gitleaks": Adapter("gitleaks", gitleaks.matches, gitleaks.parse),
    "sarif": Adapter("sarif", sarif.matches, sarif.parse, sarif.identify),
}


def read_findings(path: Path, enabled: frozenset[str]) -> tuple[str, list[Finding]]:
    """Return (scanner name, findings) for a report, or raise ReportError."""
    data = load_json(path)
    for name in sorted(ADAPTERS):
        adapter = ADAPTERS[name]
        if adapter.matches(data):
            scanner = adapter.identify(data) if adapter.identify else name
            if scanner not in enabled:
                raise ReportError(
                    f"This report was made by {scanner}, which is turned off. "
                    "Ask an administrator to enable it."
                )
            return scanner, adapter.parse(data)
    raise ReportError("This report is not in a format that any known scanner uses.")
