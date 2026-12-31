"""The scanner menu: which scanners the assistant knows how to read.

This is a fixed list written and reviewed in code. A setting can switch scanners
on or off, but it can only pick from this list: it must never load code named by
a user, because that would let anyone run their own code inside the server.

The server never RUNS these scanners. A pipeline runs them and leaves report
files; the assistant only reads them.
"""

from __future__ import annotations

from dataclasses import dataclass

CATEGORIES = ("vulnerability", "secret", "misconfiguration", "code_issue")


@dataclass(frozen=True)
class ScannerInfo:
    name: str
    category: str
    description: str
    report_format: str
    enabled_by_default: bool = True
    # For scanners read from SARIF: the tool names (lower case) they put inside the file.
    sarif_tool_names: tuple[str, ...] = ()


SCANNERS: dict[str, ScannerInfo] = {
    "trivy": ScannerInfo(
        name="trivy",
        category="vulnerability",
        description=(
            "Known vulnerabilities (CVEs) in dependencies and container images, and "
            "risky settings in Dockerfile, Kubernetes and Terraform files."
        ),
        report_format="Trivy JSON (trivy fs or trivy config, with --format json)",
    ),
    "gitleaks": ScannerInfo(
        name="gitleaks",
        category="secret",
        description="Secrets such as tokens and keys committed to code.",
        report_format="gitleaks JSON (gitleaks dir --report-format json)",
    ),
    "semgrep": ScannerInfo(
        name="semgrep",
        category="code_issue",
        description="Insecure patterns and flaws in your own source code.",
        report_format="SARIF (semgrep --sarif)",
        sarif_tool_names=("semgrep",),
    ),
    "checkov": ScannerInfo(
        name="checkov",
        category="misconfiguration",
        description="Risky settings in Terraform, Kubernetes, Dockerfile and CI files.",
        report_format="SARIF (checkov -o sarif)",
        sarif_tool_names=("checkov",),
    ),
    "zizmor": ScannerInfo(
        name="zizmor",
        category="misconfiguration",
        description=(
            "Security problems in GitHub Actions workflow files, such as unpinned "
            "actions, risky triggers and code injection."
        ),
        report_format="SARIF (zizmor --offline --format sarif)",
        sarif_tool_names=("zizmor",),
    ),
}


def parse_enabled(value: str | None) -> frozenset[str]:
    """Turn the ENABLED_SCANNERS setting into a set of scanner names.

    Not set: the defaults. Set but empty: an error (switching everything off would
    make the assistant report "nothing found" because it stopped looking).
    """
    if value is None:
        return frozenset(n for n, info in SCANNERS.items() if info.enabled_by_default)
    names = {part.strip().lower() for part in value.split(",") if part.strip()}
    if not names:
        raise ValueError("ENABLED_SCANNERS is set but empty. Enable at least one scanner.")
    unknown = sorted(names - set(SCANNERS))
    if unknown:
        shown = ", ".join(unknown)[:80]
        raise ValueError(
            f"Unknown scanner(s) in ENABLED_SCANNERS: {shown}. "
            f"Available: {', '.join(sorted(SCANNERS))}."
        )
    return frozenset(names)
