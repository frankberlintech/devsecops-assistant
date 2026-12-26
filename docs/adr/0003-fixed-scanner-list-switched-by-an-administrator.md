# 0003. A fixed scanner list, switched by an administrator

- Status: Accepted
- Date: 2026-12-26

## Context

Different companies use different scanners, so users must be able to choose. The easy way is to let a setting name any code to load. That would let anyone who can change a setting run their own code inside the server.

## Decision

The scanners the assistant can read are a fixed list written and reviewed in code (the registry). The `ENABLED_SCANNERS` setting can only pick from that list. Changing it is an administrator action. It is deliberately not an AI tool, because the model must not be able to switch its own scanners on or off.

## Consequences

- Safe by construction: configuration cannot load unreviewed code.
- Adding a scanner means adding a reviewed adapter to the project.
- A report from a disabled scanner is refused with a clear message.
- Planned: administrator commands to list, enable and disable scanners, written to the audit log.
