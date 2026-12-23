"""End-to-end test: start the real server over stdio and call it like a client would."""

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def run_session(tmp_path: Path):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    shutil.copy(ROOT / "sample_reports" / "trivy-sample.json", reports_dir)
    shutil.copy(ROOT / "sample_reports" / "gitleaks-sample.json", reports_dir)
    audit_log = tmp_path / "audit.jsonl"

    env = {
        **os.environ,
        "REPORTS_DIR": str(reports_dir),
        "AUDIT_LOG_PATH": str(audit_log),
    }
    params = StdioServerParameters(
        command=sys.executable,
        args=["-c", "from devsecops_assistant import main; main()"],
        env=env,
        cwd=str(tmp_path),  # no .env here: settings must come from the environment
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            listed = await session.call_tool("list_reports", {})
            good = await session.call_tool(
                "get_vulnerability_report",
                {"report_name": "trivy-sample.json", "min_severity": "HIGH", "limit": 3},
            )
            traversal = await session.call_tool(
                "get_vulnerability_report", {"report_name": "../../etc/passwd"}
            )
            bad_severity = await session.call_tool(
                "get_vulnerability_report",
                {"report_name": "trivy-sample.json", "min_severity": "SEVERE"},
            )
            too_many = await session.call_tool(
                "get_vulnerability_report",
                {"report_name": "trivy-sample.json", "limit": 10_000},
            )
            secrets = await session.call_tool(
                "get_secret_scan_results", {"report_name": "gitleaks-sample.json"}
            )
            wrong_tool = await session.call_tool(
                "get_secret_scan_results", {"report_name": "trivy-sample.json"}
            )
    return (
        tools, listed, good, traversal, bad_severity, too_many,
        secrets, wrong_tool, audit_log,
    )


def test_server_end_to_end(tmp_path):
    (
        tools, listed, good, traversal, bad_severity, too_many,
        secrets, wrong_tool, audit_log,
    ) = asyncio.run(run_session(tmp_path))

    # Every tool is advertised as read-only.
    by_name = {tool.name: tool for tool in tools.tools}
    assert set(by_name) == {
        "list_reports",
        "get_vulnerability_report",
        "get_secret_scan_results",
        "get_findings",
        "list_scanners",
    }
    for tool in by_name.values():
        assert tool.annotations is not None and tool.annotations.readOnlyHint is True

    assert json.loads(listed.content[0].text) == {
        "reports": ["gitleaks-sample.json", "trivy-sample.json"]
    }

    assert not good.isError
    result = json.loads(good.content[0].text)
    assert [f["id"] for f in result["findings"]] == [
        "CVE-2099-0001",
        "CVE-2099-0004",
        "CVE-2099-0002",
    ]
    assert result["counts_by_severity"]["CRITICAL"] == 2
    # Upgrade advice comes through the server too, most severe packages first.
    upgrades = {u["package"]: u for u in result["suggested_upgrades"]}
    assert len(upgrades) == 3  # limit=3 applies to upgrades as well
    assert upgrades["sample-libssl"]["suggested_version"] == "1.0.2"
    assert upgrades["sample-web-framework"]["suggested_version"] == "3.2.5"

    # The secret tool returns findings but never any secret value or personal data.
    assert not secrets.isError
    text = secrets.content[0].text
    leaks = json.loads(text)
    assert leaks["total_findings"] == 3
    assert leaks["counts_by_rule"] == {"github-pat": 2, "aws-access-token": 1}
    for forbidden in ["FIXTURE-NOT-A-REAL-SECRET", "sample.author@example.com", "Sample Author"]:
        assert forbidden not in text
    # A report of the wrong kind is refused, not reported as clean.
    assert wrong_tool.isError

    # Rejected requests come back as errors and reveal no file contents or paths.
    assert traversal.isError
    assert "passwd" not in traversal.content[0].text.lower().replace("../../etc/passwd", "")
    assert bad_severity.isError
    assert too_many.isError

    # The audit log records the calls that reached the tool code.
    lines = [json.loads(line) for line in audit_log.read_text().splitlines()]
    outcomes = [(line["tool"], line["outcome"]) for line in lines]
    assert ("list_reports", "ok") in outcomes
    assert ("get_vulnerability_report", "ok") in outcomes
    assert ("get_vulnerability_report", "rejected") in outcomes
    assert ("get_secret_scan_results", "ok") in outcomes
    assert ("get_secret_scan_results", "rejected") in outcomes
    assert "FIXTURE-NOT-A-REAL-SECRET" not in audit_log.read_text()
    assert all(line["caller"] == "local-stdio" for line in lines)
