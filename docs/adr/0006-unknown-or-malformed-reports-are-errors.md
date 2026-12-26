# 0006. Unknown or malformed reports are errors, never clean

- Status: Accepted
- Date: 2026-12-26

## Context

A report that the assistant cannot read could be shown as "no findings". For a security tool that is dangerous: someone would believe the code is clean when the tool simply failed to look.

## Decision

A file that matches no enabled scanner, is not valid JSON, or has a malformed section is an error with a clear message. "No findings" is only said when a report was read successfully and was empty. Setting no scanners at all is also an error.

## Consequences

- Users sometimes see an error where a lenient tool would have shown nothing, which is the intended trade.
- Every new adapter must reject malformed input, and tests check it.
- Known gap: older vulnerability parsing is more lenient than the newer misconfiguration parsing and should be tightened.
