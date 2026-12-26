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
from .scanners import gitleaks, trivy
from .scanners.common import ReportError, load_json


@dataclass(frozen=True)
class Adapter:
    name: str
    matches: Callable[[Any], bool]
    parse: Callable[[Any], list[Finding]]


# Must list exactly the scanners on the menu in registry.SCANNERS.
ADAPTERS: dict[str, Adapter] = {
    "trivy": Adapter("trivy", trivy.matches, trivy.parse),
    "gitleaks": Adapter("gitleaks", gitleaks.matches, gitleaks.parse),
}


def read_findings(path: Path, enabled: frozenset[str]) -> tuple[str, list[Finding]]:
    """Return (scanner name, findings) for a report, or raise ReportError."""
    data = load_json(path)
    for name in sorted(ADAPTERS):
        adapter = ADAPTERS[name]
        if adapter.matches(data):
            if name not in enabled:
                raise ReportError(
                    f"This report was made by {name}, which is turned off. "
                    "Ask an administrator to enable it."
                )
            return name, adapter.parse(data)
    raise ReportError("This report is not in a format that any known scanner uses.")
