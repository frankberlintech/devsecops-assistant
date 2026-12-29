"""The waiver file: findings a team has looked at and chosen to accept for a while.

A waiver is a reviewed, time-limited exception (decision 0015). The file is TOML, read
with the standard library, strictly: anything unexpected is an error, never a silent
"no waivers", so a typo cannot quietly change what the build lets through.

Waivers never hide anything. They only stop a finding from blocking the build, and the
check lists every waived finding with its reason, owner and expiry.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from .findings import Finding
from .registry import SCANNERS
from .scanners.common import clean_text

MAX_FILE_BYTES = 256 * 1024
MAX_WAIVERS = 1000
MAX_WINDOW_DAYS = 365  # the longest a waiver may last, from `created` to `expires`
MAX_CRITICAL_WINDOW_DAYS = 30  # a CRITICAL finding may be waived for this long at most
WARN_DAYS = 14  # a used waiver this close to its end is flagged
REASON_MIN, REASON_MAX = 10, 300
OWNER_MAX = 60

_ALLOWED_KEYS = {"scanner", "id", "path", "reason", "owner", "created", "expires"}
_REQUIRED_KEYS = _ALLOWED_KEYS - {"path"}
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}")
_PATH_RE = re.compile(r"[A-Za-z0-9._@+/-]{1,300}")


class WaiverError(Exception):
    """The waiver file cannot be trusted. The message is safe to print."""


@dataclass(frozen=True)
class Waiver:
    scanner: str
    id: str
    path: str  # "" means: this id anywhere in the reports of that scanner
    reason: str
    owner: str
    created: date
    expires: date

    @property
    def window_days(self) -> int:
        return (self.expires - self.created).days

    def label(self) -> str:
        where = f" in {self.path}" if self.path else ""
        return f"{self.scanner} {self.id}{where}"


def today() -> date:
    """The runner's date. Tests replace this function. There is deliberately no setting."""
    return date.today()


def _text(entry: int, key: str, value: Any, low: int, high: int) -> str:
    if not isinstance(value, str):
        raise WaiverError(f"Waiver {entry}: '{key}' must be text.")
    cleaned = clean_text(value)
    if cleaned != value.strip() or not low <= len(cleaned) <= high:
        raise WaiverError(
            f"Waiver {entry}: '{key}' must be plain text of {low} to {high} characters."
        )
    return cleaned


def _date(entry: int, key: str, value: Any) -> date:
    # A TOML date, not a date with a time: datetime is a subclass of date, so test the type.
    if type(value) is not date:
        raise WaiverError(f"Waiver {entry}: '{key}' must be a date such as 2027-03-31.")
    return value


def _one(entry: int, table: Any, now: date) -> Waiver:
    if not isinstance(table, dict):
        raise WaiverError(f"Waiver {entry}: it must be a [[waiver]] table.")
    unknown = sorted(set(table) - _ALLOWED_KEYS)
    if unknown:
        shown = ", ".join(clean_text(k)[:30] for k in unknown)
        raise WaiverError(f"Waiver {entry}: unknown key(s): {shown}.")
    missing = sorted(_REQUIRED_KEYS - set(table))
    if missing:
        raise WaiverError(f"Waiver {entry}: missing key(s): {', '.join(missing)}.")

    scanner = table["scanner"]
    if not isinstance(scanner, str) or scanner not in SCANNERS:
        raise WaiverError(
            f"Waiver {entry}: 'scanner' must be one of: {', '.join(sorted(SCANNERS))}."
        )
    if SCANNERS[scanner].category == "secret":
        raise WaiverError(
            f"Waiver {entry}: leaked secrets cannot be waived. Revoke the secret and remove it."
        )
    ident = table["id"]
    if not isinstance(ident, str) or not _ID_RE.fullmatch(ident):
        raise WaiverError(f"Waiver {entry}: 'id' must be one exact rule or vulnerability id.")
    path = table.get("path", "")
    if path != "":
        bad = (
            not isinstance(path, str)
            or not _PATH_RE.fullmatch(path)
            or path.startswith("/")
            or any(part in ("", ".", "..") for part in path.split("/"))
        )
        if bad:
            raise WaiverError(
                f"Waiver {entry}: 'path' must be one relative file path "
                "(no wildcards, no '..', no line number)."
            )
    reason = _text(entry, "reason", table["reason"], REASON_MIN, REASON_MAX)
    owner = _text(entry, "owner", table["owner"], 1, OWNER_MAX)
    created = _date(entry, "created", table["created"])
    expires = _date(entry, "expires", table["expires"])
    if created > now:
        raise WaiverError(f"Waiver {entry}: 'created' is in the future.")
    if expires <= created:
        raise WaiverError(f"Waiver {entry}: 'expires' must be after 'created'.")
    if (expires - created).days > MAX_WINDOW_DAYS:
        raise WaiverError(f"Waiver {entry}: a waiver may last at most {MAX_WINDOW_DAYS} days.")
    return Waiver(scanner, ident, path, reason, owner, created, expires)


def load_waivers(file_arg: str) -> list[Waiver]:
    """Read and check the waiver file. Raises WaiverError for anything wrong."""
    path = Path(file_arg).expanduser()
    try:
        if not path.is_file():
            raise WaiverError("The waiver file was not found, or is not a file.")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise WaiverError("The waiver file is too large.")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise WaiverError("The waiver file could not be read.") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise WaiverError(f"The waiver file is not valid TOML: {clean_text(error)[:120]}") from None

    extra = sorted(set(data) - {"waiver"})
    if extra:
        raise WaiverError(f"The waiver file has unknown top-level key(s): {clean_text(extra)[:80]}")
    tables = data.get("waiver", [])
    if not isinstance(tables, list):
        raise WaiverError("The waiver file must use [[waiver]] tables.")
    if len(tables) > MAX_WAIVERS:
        raise WaiverError(f"The waiver file has more than {MAX_WAIVERS} waivers.")

    now = today()
    waivers = [_one(number, table, now) for number, table in enumerate(tables, start=1)]
    seen: set[tuple[str, str, str]] = set()
    for number, waiver in enumerate(waivers, start=1):
        key = (waiver.scanner, waiver.id, waiver.path)
        if key in seen:
            raise WaiverError(f"Waiver {number}: the same scanner, id and path appear twice.")
        seen.add(key)
    return waivers


def split_expired(waivers: list[Waiver], now: date) -> tuple[list[Waiver], list[Waiver]]:
    """(still valid, expired). A waiver is valid through its `expires` day."""
    active = [w for w in waivers if w.expires >= now]
    expired = [w for w in waivers if w.expires < now]
    return active, expired


def finding_path(finding: Finding) -> str:
    file = finding.details.get("file")
    return file if isinstance(file, str) and file else finding.location


def match(finding: Finding, waivers: list[Waiver]) -> Waiver | None:
    """The waiver for this finding: exact scanner and id, and the file if the waiver names one."""
    anywhere: Waiver | None = None
    for waiver in waivers:
        if waiver.scanner != finding.scanner or waiver.id != finding.id:
            continue
        if waiver.path == "":
            anywhere = anywhere or waiver
        elif waiver.path == finding_path(finding):
            return waiver
    return anywhere


def refusal(finding: Finding, waiver: Waiver) -> str:
    """Why a matching waiver may not be applied, or "" when it may."""
    if finding.category == "secret":
        return "a leaked secret cannot be waived"
    if finding.severity == "CRITICAL" and waiver.window_days > MAX_CRITICAL_WINDOW_DAYS:
        return f"a CRITICAL finding may be waived for {MAX_CRITICAL_WINDOW_DAYS} days at most"
    return ""
