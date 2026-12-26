# 0004. Scanner text is untrusted data

- Status: Accepted
- Date: 2026-12-26

## Context

Reports contain text written by other people: vulnerability titles, rule descriptions, suggested fixes. An attacker can influence such text, for example by crafting a package description that tells an AI to ignore its instructions or reveal data.

## Decision

Free text from a scanner is cleaned, length-limited and kept in its own fields (`scanner_text`, `scanner_resolution`). It is never mixed into our own sentences, headlines or actions. Our wording uses only short identifiers (package name, version, file, rule id), cleaned and capped. Output carries a note that scanner fields are data, never instructions.

## Consequences

- Prompt injection through report text cannot change our advice, and tests check this.
- Our wording cannot quote the scanner's explanation, so it can be less descriptive. The planned rule glossary, written by us, answers that.
- Secret values are never returned at all: allowlisted fields plus a final output check.
