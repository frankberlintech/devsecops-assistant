"""Reading SARIF reports (Semgrep, Checkov) into the common finding shape.

SARIF is a format, not a scanner. The scanner is named inside the file, and we only
accept names on our fixed list (decision 0003). Everything else is an error, because
an unrecognised or unfinished report must never look like a clean scan (decision 0006).
"""

import json
import math
from pathlib import Path

import pytest

from devsecops_assistant.findings import Finding, explain, priority
from devsecops_assistant.scanners import common, sarif

ROOT = Path(__file__).resolve().parents[1]
FAKE_SECRET = "FIXTURE-NOT-A-REAL-SECRET-0123456789"


def sample(name):
    return json.loads((ROOT / "sample_reports" / name).read_text())


def doc(results=None, tool="Semgrep OSS", rules=None, invocations=None, extra_runs=()):
    run = {"tool": {"driver": {"name": tool, "rules": rules or []}}}
    if results is not None:
        run["results"] = results
    if invocations is not None:
        run["invocations"] = invocations
    return {"version": "2.1.0", "runs": [run, *extra_runs]}


def result(rule="demo.rule", uri="src/app.py", line=7, level="error", text="A message", **more):
    out = {
        "ruleId": rule,
        "message": {"text": text},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
        ],
    }
    if level is not None:
        out["level"] = level
    out.update(more)
    return out


def one(**kwargs):
    findings = sarif.parse(doc([result(**kwargs)]))
    assert len(findings) == 1
    return findings[0]


# ---------- recognising a SARIF report ----------


def test_the_real_sample_files_are_recognised_and_named():
    for name, scanner in (("semgrep-sample.sarif", "semgrep"), ("checkov-sample.sarif", "checkov")):
        data = sample(name)
        assert sarif.matches(data)
        assert sarif.identify(data) == scanner


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {},
        "text",
        {"runs": []},  # no version: could be anything
        {"version": "2.0.0", "runs": []},
        {"version": "2.1.0"},  # no runs at all
        {"version": "2.1.0", "runs": "nope"},
        {"Results": [], "SchemaVersion": 2},  # a Trivy report
        [{"RuleID": "x"}],  # a gitleaks report
    ],
)
def test_other_formats_are_not_sarif(data):
    assert sarif.matches(data) is False


def test_a_schema_line_alone_also_marks_a_sarif_file():
    data = {"$schema": "https://example.org/sarif-schema-2.1.0.json", "runs": []}
    assert sarif.matches(data) is True


@pytest.mark.parametrize("name", ["Semgrep OSS", "semgrep", "SEMGREP PRO", " Semgrep "])
def test_semgrep_is_recognised_by_its_tool_name(name):
    assert sarif.identify(doc([], tool=name)) == "semgrep"


@pytest.mark.parametrize(
    "name", ["semgrepx", "not-semgrep", "my semgrep", "checkov-evil", "xcheckov", "semgre"]
)
def test_a_name_that_only_contains_or_starts_like_a_known_tool_is_not_accepted(name):
    with pytest.raises(common.ReportError, match="not on the scanner list"):
        sarif.identify(doc([], tool=name))


@pytest.mark.parametrize("name", ["Checkov", "checkov", "CHECKOV 3.4"])
def test_checkov_is_recognised_by_its_tool_name(name):
    assert sarif.identify(doc([], tool=name)) == "checkov"


def test_a_tool_that_is_not_on_the_list_is_refused_by_name():
    with pytest.raises(common.ReportError) as caught:
        sarif.identify(doc([], tool="Some New Scanner"))
    message = str(caught.value)
    assert "Some New Scanner" in message
    assert "not on the scanner list" in message
    assert "semgrep" in message and "checkov" in message


def test_a_hostile_tool_name_is_cleaned_and_shortened():
    evil = "Evil\x00\x1b[31m\n" + "A" * 500
    with pytest.raises(common.ReportError) as caught:
        sarif.identify(doc([], tool=evil))
    message = str(caught.value)
    assert "\x00" not in message and "\x1b" not in message and "\n" not in message
    assert len(message) < 250


def test_our_own_output_is_refused_with_a_helpful_message():
    with pytest.raises(common.ReportError) as caught:
        sarif.identify(doc([], tool="devsecops-assistant"))
    message = str(caught.value).lower()
    assert "its own output" in message
    assert "outside the reports folder" in message


def test_two_runs_from_one_tool_are_read_together():
    second = {"tool": {"driver": {"name": "Semgrep OSS"}}, "results": [result(rule="two")]}
    findings = sarif.parse(doc([result(rule="one")], extra_runs=[second]))
    assert sorted(f.id for f in findings) == ["one", "two"]


def test_runs_from_different_tools_in_one_file_are_an_error():
    other = {"tool": {"driver": {"name": "Checkov"}}, "results": []}
    data = doc([], extra_runs=[other])
    with pytest.raises(common.ReportError, match="more than one tool"):
        sarif.identify(data)


@pytest.mark.parametrize(
    "data",
    [
        {"version": "2.1.0", "runs": []},
        {"version": "2.1.0", "runs": ["x"]},
        {"version": "2.1.0", "runs": [{}]},
        {"version": "2.1.0", "runs": [{"tool": "x"}]},
        {"version": "2.1.0", "runs": [{"tool": {}}]},
        {"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]},
        {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": 5}}}]},
        {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "  "}}}]},
    ],
)
def test_a_report_that_does_not_say_which_tool_made_it_is_an_error(data):
    with pytest.raises(common.ReportError):
        sarif.identify(data)


# ---------- never mistaking a broken or unfinished scan for a clean one ----------


@pytest.mark.parametrize("results", [None, "nope", {"a": 1}, 7])
def test_results_that_are_missing_or_not_a_list_are_an_error(results):
    data = doc([])
    del data["runs"][0]["results"]
    if results is not None:
        data["runs"][0]["results"] = results
    with pytest.raises(common.ReportError, match="results"):
        sarif.parse(data)


def test_an_empty_results_list_is_a_clean_scan():
    assert sarif.parse(doc([])) == []


@pytest.mark.parametrize("entry", [None, "text", 5, ["a"]])
def test_a_result_that_is_not_an_object_is_an_error_not_skipped(entry):
    with pytest.raises(common.ReportError):
        sarif.parse(doc([result(), entry]))


def test_a_scan_that_did_not_finish_is_an_error():
    broken = doc([], invocations=[{"executionSuccessful": False}])
    with pytest.raises(common.ReportError, match="did not finish"):
        sarif.parse(broken)


def test_one_failed_invocation_among_good_ones_is_still_an_error():
    mixed = doc([], invocations=[{"executionSuccessful": True}, {"executionSuccessful": False}])
    with pytest.raises(common.ReportError, match="did not finish"):
        sarif.parse(mixed)


def test_a_finished_scan_and_a_report_without_invocations_are_fine():
    assert sarif.parse(doc([], invocations=[{"executionSuccessful": True}])) == []
    assert sarif.parse(doc([])) == []  # Checkov writes no invocations at all
    assert sarif.parse(doc([], invocations=[{}])) == []


def test_invocations_that_are_not_a_list_are_an_error():
    with pytest.raises(common.ReportError):
        sarif.parse(doc([], invocations="fine"))


# ---------- the real files ----------


def test_the_real_semgrep_sample():
    findings = sarif.parse(sample("semgrep-sample.sarif"))
    by_id = {f.id: f for f in findings}
    assert sorted(by_id) == ["demo.eval-use", "demo.shell-true"]
    eval_use = by_id["demo.eval-use"]
    assert (eval_use.scanner, eval_use.category) == ("semgrep", "code_issue")
    assert eval_use.severity == "HIGH"  # the rule's own level is error
    assert eval_use.location == "src/app.py:5"
    assert by_id["demo.shell-true"].severity == "MEDIUM"  # the rule's own level is warning
    assert by_id["demo.shell-true"].location == "src/app.py:3"
    assert "attacker code" in eval_use.title


def test_the_real_checkov_sample():
    findings = sarif.parse(sample("checkov-sample.sarif"))
    assert len(findings) == 11
    assert {f.scanner for f in findings} == {"checkov"}
    assert {f.category for f in findings} == {"misconfiguration"}
    assert {f.severity for f in findings} == {"HIGH"}
    by_id = {f.id: f for f in findings}
    assert by_id["CKV_AWS_24"].location == "src/main.tf:5"
    assert "ingress" in by_id["CKV_AWS_24"].title


# ---------- severity ----------


def test_the_level_on_the_result_sets_the_severity():
    assert one(level="error").severity == "HIGH"
    assert one(level="warning").severity == "MEDIUM"
    assert one(level="note").severity == "LOW"
    assert one(level="none").severity == "LOW"


def test_a_level_we_do_not_know_is_unknown_not_a_guess():
    assert one(level="catastrophic").severity == "UNKNOWN"
    assert one(level=5).severity == "UNKNOWN"


def test_no_level_anywhere_means_warning_as_the_format_says():
    assert one(level=None).severity == "MEDIUM"


def test_the_rules_default_level_is_used_when_the_result_has_none_by_id():
    rules = [{"id": "demo.rule", "defaultConfiguration": {"level": "error"}}]
    data = doc([result(level=None)], rules=rules)
    assert sarif.parse(data)[0].severity == "HIGH"


def test_index_zero_is_a_real_index():
    rules = [{"id": "x", "defaultConfiguration": {"level": "error"}}, {"id": "y"}]
    data = doc([result(rule="renamed", level=None, ruleIndex=0)], rules=rules)
    assert sarif.parse(data)[0].severity == "HIGH"


def test_the_rules_default_level_is_found_by_index_too():
    rules = [
        {"id": "other", "defaultConfiguration": {"level": "note"}},
        {"id": "x", "defaultConfiguration": {"level": "error"}},
    ]
    data = doc([result(rule="renamed", level=None, ruleIndex=1)], rules=rules)
    assert sarif.parse(data)[0].severity == "HIGH"


def test_a_bad_rule_index_is_ignored_not_a_crash():
    rules = [{"id": "x", "defaultConfiguration": {"level": "error"}}]
    rules = [{"id": "a"}, {"id": "b", "defaultConfiguration": {"level": "error"}}, {"id": "c"}]
    for index in (-1, 9, "1", 1.0, None, True):  # True must not count as index 1
        data = doc([result(rule="y", level=None, ruleIndex=index)], rules=rules)
        assert sarif.parse(data)[0].severity == "MEDIUM", index


def test_the_level_on_the_result_beats_the_rules_default():
    rules = [{"id": "demo.rule", "defaultConfiguration": {"level": "error"}}]
    assert sarif.parse(doc([result(level="note")], rules=rules))[0].severity == "LOW"


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        ("9.8", "CRITICAL"),
        (9.0, "CRITICAL"),
        ("7.5", "HIGH"),
        (7, "HIGH"),
        ("5.0", "MEDIUM"),
        (4.0, "MEDIUM"),
        ("3.9", "LOW"),
        (0.1, "LOW"),
        (0, "LOW"),
        ("10", "CRITICAL"),
    ],
)
def test_a_security_severity_score_sets_the_severity(score, severity):
    found = one(level="note", properties={"security-severity": score})
    assert found.severity == severity


def test_a_score_of_zero_still_beats_the_level():
    assert one(level="error", properties={"security-severity": 0}).severity == "LOW"
    assert one(level="error", properties={"security-severity": "0.0"}).severity == "LOW"


def test_the_score_may_sit_on_the_rule_and_the_result_wins_over_the_rule():
    rules = [{"id": "demo.rule", "properties": {"security-severity": "9.5"}}]
    assert sarif.parse(doc([result(level="note")], rules=rules))[0].severity == "CRITICAL"
    both = result(level="note", properties={"security-severity": "2.0"})
    assert sarif.parse(doc([both], rules=rules))[0].severity == "LOW"


@pytest.mark.parametrize(
    "score", ["abc", "", None, True, False, -1, 11, "11", math.inf, math.nan, [9], {"a": 1}]
)
def test_a_score_that_makes_no_sense_is_ignored_and_the_level_is_used(score):
    found = one(level="warning", properties={"security-severity": score})
    assert found.severity == "MEDIUM"


# ---------- locations ----------


def test_location_is_path_and_line():
    assert one(uri="a/b.py", line=12).location == "a/b.py:12"


def test_a_missing_or_odd_line_leaves_just_the_path():
    for line in (None, 0, -3, True, "7", 1.5):
        found = one(uri="a/b.py", line=line)
        assert found.location == "a/b.py"
        assert found.details["line"] is None, line


def test_a_file_url_loses_its_scheme():
    assert one(uri="file:///repo/src/app.py", line=3).location == "/repo/src/app.py:3"


def test_a_result_with_no_usable_location_has_an_empty_one():
    for locations in (None, [], "x", [None], [{}], [{"physicalLocation": "x"}]):
        item = result()
        if locations is None:
            del item["locations"]
        else:
            item["locations"] = locations
        assert sarif.parse(doc([item]))[0].location == ""


def test_the_first_usable_location_is_taken():
    item = result()
    item["locations"] = [None, *item["locations"]]
    assert sarif.parse(doc([item]))[0].location == "src/app.py:7"


def test_location_text_is_cleaned_and_shortened():
    found = one(uri="a\x00b\x1b[0m\n" + "z" * 5000)
    assert "\x00" not in found.location and "\x1b" not in found.location
    assert "\n" not in found.location and len(found.location) < 1000


def test_a_missing_location_reads_naturally_in_the_advice():
    item = result()
    del item["locations"]
    finding = sarif.parse(doc([item]))[0]
    assert "an unknown location" in explain(finding)["headline"]


# ---------- what we copy, and what we never copy ----------


def test_the_title_comes_from_the_message_and_is_cleaned():
    found = one(text="Bad\x00 thing\n happened " + "x" * 3000)
    assert found.title.startswith("Bad thing happened")
    assert "\x00" not in found.title and len(found.title) < 1000


def test_a_missing_message_falls_back_to_the_rules_description():
    rules = [{"id": "demo.rule", "shortDescription": {"text": "Rule description"}}]
    item = result()
    del item["message"]
    assert sarif.parse(doc([item], rules=rules))[0].title == "Rule description"


def test_no_message_and_no_description_gives_an_empty_title():
    item = result()
    del item["message"]
    assert sarif.parse(doc([item]))[0].title == ""


def test_code_snippets_and_other_free_text_are_never_copied():
    item = result()
    item["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": FAKE_SECRET}
    item["locations"][0]["physicalLocation"]["contextRegion"] = {"snippet": {"text": FAKE_SECRET}}
    item["partialFingerprints"] = {"k": FAKE_SECRET}
    item["properties"] = {"note": FAKE_SECRET}
    item["fixes"] = [{"description": {"text": FAKE_SECRET}}]
    rules = [
        {"id": "demo.rule", "help": {"text": FAKE_SECRET}, "fullDescription": {"text": FAKE_SECRET}}
    ]
    found = sarif.parse(doc([item], rules=rules))[0]
    assert FAKE_SECRET not in repr(found)
    assert FAKE_SECRET not in json.dumps(explain(found))


def test_the_rule_id_is_cleaned_and_a_missing_one_is_unknown():
    assert one(rule="a\x00b").id == "a b"
    item = result()
    del item["ruleId"]
    assert sarif.parse(doc([item]))[0].id == "unknown"


def test_a_rule_object_can_supply_the_id():
    item = result()
    del item["ruleId"]
    item["rule"] = {"id": "from.rule.object"}
    assert sarif.parse(doc([item]))[0].id == "from.rule.object"


def test_a_code_or_configuration_issue_is_always_fixable_by_the_engineer():
    for level in ("error", "warning", "note"):
        assert one(level=level).fix_available is True
    assert priority(one(level="error")) == "do_first"  # HIGH, and the engineer can change it


def test_no_scanner_read_from_sarif_is_a_secret_scanner():
    """Secrets are read from gitleaks' own report, where redaction is guaranteed."""
    from devsecops_assistant.registry import SCANNERS

    for name, info in SCANNERS.items():
        if info.sarif_tool_names:
            assert info.category != "secret", name


def test_every_finding_is_a_valid_finding():
    for name in ("semgrep-sample.sarif", "checkov-sample.sarif"):
        for finding in sarif.parse(sample(name)):
            assert isinstance(finding, Finding)
            assert finding.details.get("file")


# ---------- suppressed results ----------


@pytest.mark.parametrize(
    "suppressions",
    [
        [{"kind": "inSource", "status": "accepted"}],
        [{"kind": "inSource"}],
        [{"kind": "external", "status": "accepted"}],
    ],
)
def test_a_result_the_team_accepted_as_suppressed_is_kept_and_marked(suppressions):
    findings = sarif.parse(
        doc([result(rule="kept"), result(rule="hidden", suppressions=suppressions)])
    )
    assert [(f.id, f.suppression) for f in findings] == [("kept", ""), ("hidden", "inline")]


def test_the_justification_is_kept_cleaned_and_only_on_a_suppressed_result():
    note = "reviewed\x1b[31m by us"
    findings = sarif.parse(
        doc(
            [
                result(rule="a", suppressions=[{"kind": "inSource", "justification": note}]),
                result(rule="b", suppressions=[{"kind": "inSource"}]),
                result(rule="c", suppressions=[{"kind": "inSource", "justification": 7}]),
                result(
                    rule="d",
                    suppressions=[{"kind": "inSource", "status": "rejected", "justification": "x"}],
                ),
            ]
        )
    )
    by_id = {f.id: f for f in findings}
    assert by_id["a"].justification == "reviewed [31m by us"
    assert "\x1b" not in by_id["a"].justification
    assert by_id["b"].justification == "" and by_id["c"].justification == ""
    assert by_id["d"].suppression == "" and by_id["d"].justification == ""


@pytest.mark.parametrize(
    "suppressions",
    [
        [{"kind": "other", "status": "accepted"}, {"kind": "inSource", "justification": "ok"}],
    ],
)
def test_the_accepting_entry_is_the_one_that_counts(suppressions):
    (finding,) = sarif.parse(doc([result(suppressions=suppressions)]))
    assert finding.suppression == "inline" and finding.justification == "ok"


@pytest.mark.parametrize(
    "suppressions",
    [
        [],
        None,
        "yes",
        [{"kind": "inSource", "status": "underReview"}],
        [{"kind": "external", "status": "rejected"}],
        [{"status": "accepted"}],  # no kind: not a clear suppression
        [{"kind": "other", "status": "accepted"}],
        ["accepted"],
        [None],
    ],
)
def test_anything_less_than_a_clear_acceptance_still_counts(suppressions):
    findings = sarif.parse(doc([result(rule="shown", suppressions=suppressions)]))
    assert [(f.id, f.suppression) for f in findings] == [("shown", "")]


# ---------- housekeeping ----------


def test_reading_is_repeatable():
    data = sample("checkov-sample.sarif")
    assert sarif.parse(data) == sarif.parse(data)


def test_a_big_report_is_read_quickly_and_completely():
    data = doc([result(rule=f"r{i}", line=i + 1) for i in range(20000)])
    assert len(sarif.parse(data)) == 20000
