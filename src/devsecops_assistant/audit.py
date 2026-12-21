"""Append-only audit log: one JSON line per tool call.

The log records who called which tool with which arguments and what happened.
It never records secrets or report contents. If the log cannot be written, the
exception propagates and the tool call fails: no audit trail, no action.

Never print to stdout in this server. With the stdio transport, stdout is the
protocol channel and stray output would corrupt it.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def write_audit(
    path: Path,
    *,
    tool: str,
    arguments: dict[str, Any],
    outcome: str,
    detail: dict[str, Any] | None = None,
) -> None:
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "caller": "local-stdio",  # stdio has no user identity; HTTP auth adds one later
        "tool": tool,
        "arguments": arguments,
        "outcome": outcome,
        **(detail or {}),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=True) + "\n")
