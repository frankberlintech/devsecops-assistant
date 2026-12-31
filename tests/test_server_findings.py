"""End to end: the new tools, called through the real server over stdio."""

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ["FIXTURE-NOT-A-REAL-SECRET", "sample.author@example.com", "Sample Author"]


async def session_calls(tmp_path, calls, enabled=None, extra_reports=None):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    for name, content in (extra_reports or {}).items():
        (reports_dir / name).write_text(json.dumps(content))
    for name in ("trivy-sample.json", "gitleaks-sample.json", "trivy-requests-sample.json"):
        shutil.copy(ROOT / "sample_reports" / name, reports_dir)
    audit_log = tmp_path / "audit.jsonl"
    env = {**os.environ, "REPORTS_DIR": str(reports_dir), "AUDIT_LOG_PATH": str(audit_log)}
    env.pop("ENABLED_SCANNERS", None)
    if enabled:
        env["ENABLED_SCANNERS"] = enabled
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "from devsecops_assistant import main; main()"],
        env=env,
        cwd=str(tmp_path),
    )
    results = []
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        for tool, arguments in calls:
            results.append(await session.call_tool(tool, arguments))
    return results, audit_log


def body(result):
    return json.loads(result.content[0].text)


def test_new_tools_with_everything_enabled(tmp_path):
    (scanners, secrets, summary, trivy_out, bad_detail, traversal), audit_log = asyncio.run(
        session_calls(
            tmp_path,
            [
                ("list_scanners", {}),
                ("get_findings", {"report_name": "gitleaks-sample.json"}),
                ("get_findings", {"report_name": "gitleaks-sample.json", "detail": "summary"}),
                ("get_findings", {"report_name": "trivy-sample.json"}),
                ("get_findings", {"report_name": "trivy-sample.json", "detail": "verbose"}),
                ("get_findings", {"report_name": "../../etc/passwd"}),
            ],
        )
    )

    menu = {s["name"]: s for s in body(scanners)["scanners"]}
    assert set(menu) == {"trivy", "gitleaks", "semgrep", "checkov", "zizmor"}
    assert all(s["enabled"] for s in menu.values())

    # Secrets: urgent, explained, and never revealed.
    text = secrets.content[0].text
    leaks = body(secrets)
    assert leaks["scanner"] == "gitleaks" and leaks["total_findings"] == 3
    assert leaks["unique_findings"] == 2  # two of the three results are the same rule in one file
    assert leaks["counts"]["by_priority"]["do_first"] == 2
    assert leaks["findings"][0]["what_to_do"][0].lower().startswith("revoke")
    assert not any(bad in text for bad in FORBIDDEN)

    # Summary mode is compact.
    compact = body(summary)["findings"][0]
    assert "what_to_do" not in compact and compact["headline"]

    # Vulnerabilities: most urgent first, upgrade advice included.
    vulns = body(trivy_out)
    assert vulns["findings"][0]["priority"] == "do_first"
    upgrades = {u["package"]: u for u in vulns["suggested_upgrades"]}
    assert upgrades["sample-libssl"]["suggested_version"] == "1.0.2"

    # Most urgent first, whatever order the scanner wrote them in.
    assert [x["id"] for x in vulns["findings"]] == [
        "CVE-2099-0001",
        "CVE-2099-0004",
        "CVE-2099-0006",
        "CVE-2099-0002",
        "CVE-2099-0005",
        "CVE-2099-0003",
    ]

    # Bad input is refused.
    assert bad_detail.isError and traversal.isError

    log = audit_log.read_text()
    assert '"tool": "get_findings"' in log and '"outcome": "rejected"' in log
    assert not any(bad in log for bad in FORBIDDEN)


def test_every_finding_recommends_the_one_upgrade_that_fixes_the_whole_package(tmp_path):
    (result,), _ = asyncio.run(
        session_calls(tmp_path, [("get_findings", {"report_name": "trivy-requests-sample.json"})])
    )
    findings = body(result)["findings"]
    assert len(findings) == 5
    for finding in findings:
        assert finding["what_to_do"][0] == "Upgrade requests to 2.33.0 or later."
        assert "5 known issues" in finding["what_to_do"][1]
    assert body(result)["suggested_upgrades"][0]["suggested_version"] == "2.33.0"


def test_a_disabled_scanner_is_listed_as_off_and_its_reports_are_refused(tmp_path):
    (scanners, refused, allowed), _ = asyncio.run(
        session_calls(
            tmp_path,
            [
                ("list_scanners", {}),
                ("get_findings", {"report_name": "gitleaks-sample.json"}),
                ("get_findings", {"report_name": "trivy-sample.json"}),
            ],
            enabled="trivy",
        )
    )
    menu = {s["name"]: s["enabled"] for s in body(scanners)["scanners"]}
    assert menu == {
        "trivy": True,
        "gitleaks": False,
        "semgrep": False,
        "checkov": False,
        "zizmor": False,
    }
    assert refused.isError and "turned off" in refused.content[0].text
    assert not allowed.isError


def test_overview_and_actions_in_the_real_tool_output(tmp_path):
    (leaks, requests_out), _ = asyncio.run(
        session_calls(
            tmp_path,
            [
                ("get_findings", {"report_name": "gitleaks-sample.json", "detail": "summary"}),
                (
                    "get_findings",
                    {"report_name": "trivy-requests-sample.json", "detail": "summary"},
                ),
            ],
        )
    )
    secrets = body(leaks)
    assert secrets["total_findings"] == 3 and secrets["unique_findings"] == 2
    assert "1 was a repeat" in secrets["overview"]
    assert len(secrets["actions"]) == 2
    assert not any(bad in leaks.content[0].text for bad in FORBIDDEN)
    merged = [x for x in secrets["findings"] if x["location"] == "app/config.py"]
    assert merged and merged[0]["occurrences"] == 2

    package = body(requests_out)
    assert package["unique_findings"] == 5
    assert [a["action"] for a in package["actions"]] == [
        "Upgrade requests from 2.19.0 to 2.33.0 or later."
    ]
    assert package["actions"][0]["covers"] == 5
    assert package["overview"].startswith("Found 5 issues")


def test_summary_mode_leaves_out_the_long_upgrade_table_but_guided_keeps_it(tmp_path):
    (summary, guided), _ = asyncio.run(
        session_calls(
            tmp_path,
            [
                (
                    "get_findings",
                    {"report_name": "trivy-requests-sample.json", "detail": "summary"},
                ),
                ("get_findings", {"report_name": "trivy-requests-sample.json", "detail": "guided"}),
            ],
        )
    )
    short = body(summary)
    assert "suggested_upgrades" not in short and "upgrade_note" not in short
    assert short["actions"][0]["action"] == "Upgrade requests from 2.19.0 to 2.33.0 or later."
    assert "suggested_upgrades" in body(guided)


def test_a_major_version_jump_reaches_the_action_through_the_real_tool(tmp_path):
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2099-1111",
                        "PkgName": "oldlib",
                        "InstalledVersion": "1.9.0",
                        "FixedVersion": "2.0.1",
                        "Severity": "HIGH",
                        "Title": "fixture",
                    }
                ],
            }
        ],
    }
    (result,), _ = asyncio.run(
        session_calls(
            tmp_path,
            [("get_findings", {"report_name": "major.json", "detail": "summary"})],
            extra_reports={"major.json": report},
        )
    )
    action = body(result)["actions"][0]["action"]
    assert action.startswith("Upgrade oldlib from 1.9.0 to 2.0.1 or later.")
    assert "major version change" in action
