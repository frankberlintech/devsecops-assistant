"""Shared safety helpers for every scanner reader.

Everything that touches the filesystem or returns scanned text to the model
goes through these functions, so the rules are written once.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .. import config

SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# A plain file name only: no slashes, no leading dot, no "..", must end in .json or .sarif.
REPORT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*\.(json|sarif)")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class ReportError(ValueError):
    """A problem with the request or the report, safe to show to the caller."""


def clean_text(value: Any) -> str:
    """Make scanned text safe to return: strip control characters, shorten it."""
    text = _CONTROL_CHARS.sub(" ", str(value if value is not None else ""))
    text = " ".join(text.split())
    if len(text) > config.TEXT_MAX_CHARS:
        text = text[: config.TEXT_MAX_CHARS - 1] + "…"
    return text


def load_json(path: Path) -> Any:
    """Read a report file as JSON. Size was already capped by resolve_report."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReportError("Report is not valid JSON.") from None


def resolve_report(reports_dir: Path, report_name: str) -> Path:
    """Return the real path of a report inside reports_dir, or raise ReportError.

    reports_dir must already be resolved (see config.load_settings).
    """
    if (
        not isinstance(report_name, str)
        or len(report_name) > 100
        or not REPORT_NAME_RE.fullmatch(report_name)
    ):
        raise ReportError(
            "Invalid report name. Use a plain file name ending in .json (see list_reports)."
        )
    try:
        resolved = (reports_dir / report_name).resolve(strict=True)
    except (FileNotFoundError, OSError):
        raise ReportError("Report not found. Use list_reports to see what exists.") from None
    # Rejects symlinks that point outside the reports folder.
    if resolved.parent != reports_dir or not resolved.is_file():
        raise ReportError("Report not found. Use list_reports to see what exists.")
    if resolved.stat().st_size > config.MAX_REPORT_BYTES:
        raise ReportError("Report is too large to read.")
    return resolved


def list_report_names(reports_dir: Path) -> list[str]:
    names: list[str] = []
    for entry in sorted(reports_dir.iterdir()):
        try:
            resolve_report(reports_dir, entry.name)
        except ReportError:
            continue
        names.append(entry.name)
    return names
