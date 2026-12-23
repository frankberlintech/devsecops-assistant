"""Settings come from environment variables only. No secrets live in code.

Version 1 needs no secrets at all: it reads local scan reports. Later tools that
call real services (GitHub, cloud APIs) will read their tokens the same way,
from the environment, and never from source files.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

from .registry import parse_enabled

# Hard limits that protect the server and keep model context small.
MAX_REPORT_BYTES = 5 * 1024 * 1024  # refuse report files larger than 5 MB
MAX_LIMIT = 25  # most findings one call may return
TEXT_MAX_CHARS = 300  # longest text field returned to the model


@dataclass(frozen=True)
class Settings:
    reports_dir: Path
    audit_log_path: Path
    enabled_scanners: frozenset[str]


def load_settings() -> Settings:
    # Reads a git-ignored .env from the current folder upward, if one exists.
    # Real environment variables always win over the .env file.
    load_dotenv(find_dotenv(usecwd=True))

    reports = os.environ.get("REPORTS_DIR")
    if not reports:
        raise RuntimeError(
            "REPORTS_DIR is not set. Copy .env.example to .env and set it."
        )
    reports_dir = Path(reports).expanduser().resolve()
    if not reports_dir.is_dir():
        raise RuntimeError(f"REPORTS_DIR is not a folder: {reports_dir}")

    audit_log_path = Path(
        os.environ.get("AUDIT_LOG_PATH", "logs/audit.jsonl")
    ).expanduser()
    enabled_scanners = parse_enabled(os.environ.get("ENABLED_SCANNERS"))
    return Settings(
        reports_dir=reports_dir,
        audit_log_path=audit_log_path,
        enabled_scanners=enabled_scanners,
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings once per process."""
    return load_settings()
