"""The waiver file (decision 0015): strict reading, exact matching, hard limits."""

from datetime import date

import pytest

from devsecops_assistant import waivers
from devsecops_assistant.findings import Finding

TODAY = date(2026, 12, 29)

GOOD = """
[[waiver]]
scanner = "semgrep"
id      = "demo.shell-true"
path    = "src/app.py"
reason  = "Input comes from our own fixed config."
owner   = "frank"
created = 2026-12-01
expires = 2027-03-01
"""


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(waivers, "today", lambda: TODAY)


def write(tmp_path, text, name="waivers.toml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def load(tmp_path, text):
    return waivers.load_waivers(write(tmp_path, text))


def entry(**changes):
    fields = {
        "scanner": '"semgrep"',
        "id": '"demo.rule"',
        "reason": '"A good enough reason."',
        "owner": '"frank"',
        "created": "2026-12-01",
        "expires": "2027-02-01",
    }
    fields.update(changes)
    lines = ["[[waiver]]"] + [f"{k} = {v}" for k, v in fields.items() if v is not None]
    return "\n".join(lines) + "\n"


def finding(**more):
    base = {
        "scanner": "semgrep",
        "category": "code_issue",
        "severity": "HIGH",
        "id": "demo.shell-true",
        "location": "src/app.py:3",
        "details": {"file": "src/app.py", "line": 3},
    }
    base.update(more)
    return Finding(**base)


# ---------- reading a good file ----------


def test_a_good_waiver_is_read_with_every_field(tmp_path):
    (w,) = load(tmp_path, GOOD)
    assert (w.scanner, w.id, w.path, w.owner) == (
        "semgrep",
        "demo.shell-true",
        "src/app.py",
        "frank",
    )
    assert w.reason == "Input comes from our own fixed config."
    assert (w.created, w.expires) == (date(2026, 12, 1), date(2027, 3, 1))
    assert w.window_days == 90


def test_the_path_is_optional(tmp_path):
    (w,) = load(tmp_path, entry())
    assert w.path == ""


def test_an_empty_file_is_no_waivers(tmp_path):
    assert load(tmp_path, "# nothing yet\n") == []


def test_comments_are_allowed(tmp_path):
    assert len(load(tmp_path, "# why\n" + GOOD)) == 1


def test_several_waivers_keep_their_order(tmp_path):
    text = entry(id='"a.one"') + entry(id='"b.two"')
    assert [w.id for w in load(tmp_path, text)] == ["a.one", "b.two"]


def test_the_same_id_may_be_waived_in_two_files(tmp_path):
    text = entry(path='"a.py"') + entry(path='"b.py"')
    assert len(load(tmp_path, text)) == 2


def test_an_id_and_the_same_id_in_one_file_may_both_exist(tmp_path):
    assert len(load(tmp_path, entry() + entry(path='"a.py"'))) == 2


@pytest.mark.parametrize(
    "ident",
    ["CVE-2024-12345", "CKV_AWS_20", "GHSA-abcd-1234-wxyz", "python.lang.security.audit.x-y.z"],
)
def test_real_world_ids_are_accepted(tmp_path, ident):
    assert load(tmp_path, entry(id=f'"{ident}"'))[0].id == ident


def test_every_scanner_that_reports_findings_other_than_secrets_is_accepted(tmp_path):
    for scanner in ("trivy", "semgrep", "checkov"):
        assert load(tmp_path, entry(scanner=f'"{scanner}"'))[0].scanner == scanner


# ---------- a bad file is an error, never "no waivers" ----------


def bad(tmp_path, text, *words):
    with pytest.raises(waivers.WaiverError) as caught:
        load(tmp_path, text)
    message = str(caught.value).lower()
    for word in words:
        assert word.lower() in message, message


def test_a_missing_file_is_an_error(tmp_path):
    with pytest.raises(waivers.WaiverError, match="not found"):
        waivers.load_waivers(str(tmp_path / "nope.toml"))


def test_a_folder_is_not_a_waiver_file(tmp_path):
    with pytest.raises(waivers.WaiverError, match="not found"):
        waivers.load_waivers(str(tmp_path))


def test_invalid_toml_is_an_error(tmp_path):
    bad(tmp_path, "[[waiver]\nscanner =", "not valid toml")


def test_a_file_that_is_not_text_is_an_error(tmp_path):
    path = tmp_path / "w.toml"
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(waivers.WaiverError, match="could not be read"):
        waivers.load_waivers(str(path))


def test_a_huge_file_is_refused(tmp_path):
    path = write(tmp_path, "#" * (waivers.MAX_FILE_BYTES + 1))
    with pytest.raises(waivers.WaiverError, match="too large"):
        waivers.load_waivers(path)


def test_the_size_limit_is_inclusive(tmp_path):
    path = write(tmp_path, "#" * waivers.MAX_FILE_BYTES)
    assert waivers.load_waivers(path) == []


def test_too_many_waivers_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(waivers, "MAX_WAIVERS", 2)
    text = "".join(entry(id=f'"r.{i}"') for i in range(3))
    bad(tmp_path, text, "more than 2")
    assert len(load(tmp_path, text.rsplit("[[waiver]]", 1)[0])) == 2


def test_an_unknown_top_level_key_is_an_error(tmp_path):
    bad(tmp_path, 'waivers = "x"\n' + GOOD, "unknown top-level")


def test_waiver_must_be_a_list_of_tables(tmp_path):
    bad(tmp_path, "[waiver]\nscanner = 'semgrep'\n", "[[waiver]]")


def test_an_unknown_key_in_a_waiver_is_an_error(tmp_path):
    bad(tmp_path, entry(severity='"HIGH"'), "waiver 1", "unknown", "severity")


@pytest.mark.parametrize("key", ["scanner", "id", "reason", "owner", "created", "expires"])
def test_a_missing_required_key_is_an_error(tmp_path, key):
    bad(tmp_path, entry(**{key: None}), "missing", key)


def test_the_entry_number_is_named_in_the_error(tmp_path):
    bad(tmp_path, entry() + entry(id='"bad id"'), "waiver 2")


@pytest.mark.parametrize("scanner", ['"nessus"', '"Semgrep"', "5", '""'])
def test_a_scanner_off_the_list_is_an_error(tmp_path, scanner):
    bad(tmp_path, entry(scanner=scanner), "scanner")


def test_a_secret_scanner_cannot_be_waived(tmp_path):
    bad(tmp_path, entry(scanner='"gitleaks"'), "secret", "revoke")


@pytest.mark.parametrize(
    "ident",
    ['"CVE-*"', '"a b"', '""', '"-start"', "7", '"x?y"', '"' + "a" * 201 + '"'],
)
def test_an_id_must_be_one_exact_id(tmp_path, ident):
    bad(tmp_path, entry(id=ident), "'id'")


def test_the_longest_id_is_accepted(tmp_path):
    assert load(tmp_path, entry(id='"' + "a" * 200 + '"'))


@pytest.mark.parametrize(
    "path",
    ['"/etc/passwd"', '"../x.py"', '"a/../b.py"', '"src/*.py"', '"src/app.py:5"', '"a//b.py"',
     '"./a.py"', '"src\\\\app.py"', '"src/"', "5", '"a b.py"', '"C:/x.py"'],
)  # fmt: skip
def test_a_path_must_be_one_relative_file_without_tricks(tmp_path, path):
    bad(tmp_path, entry(path=path), "'path'")


@pytest.mark.parametrize("reason", ['""', '"short"', '"' + "r" * 301 + '"', "5"])
def test_the_reason_must_be_a_real_sentence(tmp_path, reason):
    bad(tmp_path, entry(reason=reason), "'reason'")


def test_the_reason_length_limits_are_inclusive(tmp_path):
    assert load(tmp_path, entry(reason='"' + "r" * 10 + '"'))
    assert load(tmp_path, entry(reason='"' + "r" * 300 + '"'))
    bad(tmp_path, entry(reason='"' + "r" * 9 + '"'), "'reason'")


def test_a_reason_with_control_characters_is_refused(tmp_path):
    bad(tmp_path, entry(reason='"fine reason \\u001b[31m red"'), "'reason'")


def test_a_reason_with_line_breaks_is_refused(tmp_path):
    bad(tmp_path, entry(reason='"fine reason\\nsecond line"'), "'reason'")


@pytest.mark.parametrize("owner", ['""', '"' + "o" * 61 + '"', "5", '"a\\tb"'])
def test_the_owner_must_be_a_short_plain_name(tmp_path, owner):
    bad(tmp_path, entry(owner=owner), "'owner'")


def test_the_longest_owner_is_accepted(tmp_path):
    assert load(tmp_path, entry(owner='"' + "o" * 60 + '"'))


@pytest.mark.parametrize("key", ["created", "expires"])
@pytest.mark.parametrize("value", ['"2027-01-01"', "2027-01-01T10:00:00", "20270101", "true"])
def test_dates_must_be_real_toml_dates(tmp_path, key, value):
    bad(tmp_path, entry(**{key: value}), f"'{key}'", "date")


def test_a_waiver_cannot_be_created_in_the_future(tmp_path):
    bad(tmp_path, entry(created="2026-12-30", expires="2027-01-30"), "future")


def test_created_today_is_fine(tmp_path):
    assert load(tmp_path, entry(created="2026-12-29", expires="2027-01-29"))


def test_it_must_end_after_it_starts(tmp_path):
    bad(tmp_path, entry(created="2026-12-01", expires="2026-12-01"), "after")
    bad(tmp_path, entry(created="2026-12-02", expires="2026-12-01"), "after")


def test_a_waiver_may_last_a_year_and_no_more(tmp_path):
    assert load(tmp_path, entry(created="2026-01-01", expires="2027-01-01"))  # 365 days
    bad(tmp_path, entry(created="2026-01-01", expires="2027-01-02"), "365")


def test_the_same_scanner_id_and_path_twice_is_an_error(tmp_path):
    bad(tmp_path, entry(path='"a.py"') + entry(path='"a.py"'), "waiver 2", "twice")
    bad(tmp_path, entry() + entry(), "twice")


def test_the_error_never_echoes_the_file_content(tmp_path):
    bad_text = 'secret_value = "hunter2-NOT-REAL"\n'
    with pytest.raises(waivers.WaiverError) as caught:
        load(tmp_path, bad_text)
    assert "hunter2" not in str(caught.value)


def test_a_toml_syntax_error_message_is_capped_and_cleaned(tmp_path):
    with pytest.raises(waivers.WaiverError) as caught:
        load(tmp_path, "x = \x1b[31m\n")
    assert "\x1b" not in str(caught.value)
    assert len(str(caught.value)) < 200


# ---------- today comes from one function ----------


def test_today_is_the_real_date_by_default(monkeypatch):
    monkeypatch.undo()
    assert waivers.today() == date.today()


def test_no_environment_variable_can_move_the_date(tmp_path, monkeypatch):
    monkeypatch.setenv("TODAY", "2000-01-01")
    monkeypatch.setenv("DEVSECOPS_TODAY", "2000-01-01")
    monkeypatch.undo()
    assert waivers.today() == date.today()


# ---------- expiry ----------


def make(**changes):
    base = {
        "scanner": "semgrep", "id": "demo.shell-true", "path": "", "reason": "A good reason here.",
        "owner": "frank", "created": date(2026, 12, 1), "expires": date(2027, 3, 1),
    }  # fmt: skip
    base.update(changes)
    return waivers.Waiver(**base)


def test_a_waiver_is_valid_through_its_last_day():
    active, expired = waivers.split_expired([make(expires=TODAY)], TODAY)
    assert (len(active), len(expired)) == (1, 0)


def test_the_day_after_it_has_expired():
    active, expired = waivers.split_expired([make(expires=date(2026, 12, 28))], TODAY)
    assert (len(active), len(expired)) == (0, 1)


# ---------- matching ----------


def test_the_scanner_and_id_must_both_match():
    assert waivers.match(finding(), [make()]) is not None
    assert waivers.match(finding(scanner="checkov"), [make()]) is None
    assert waivers.match(finding(id="demo.other"), [make()]) is None


def test_ids_are_compared_exactly_not_by_prefix_or_case():
    assert waivers.match(finding(id="demo.shell-true-2"), [make()]) is None
    assert waivers.match(finding(id="DEMO.SHELL-TRUE"), [make()]) is None
    assert waivers.match(finding(id="demo.shell"), [make(id="demo.shell-true")]) is None


def test_a_path_waiver_covers_only_that_file():
    waiver = make(path="src/app.py")
    assert waivers.match(finding(), [waiver]) is waiver
    other = finding(location="src/other.py:3", details={"file": "src/other.py", "line": 3})
    assert waivers.match(other, [waiver]) is None


def test_a_path_waiver_does_not_match_a_longer_or_shorter_path():
    waiver = make(path="src/app.py")
    longer = finding(details={"file": "src/app.py.bak"})
    shorter = finding(details={"file": "app.py"})
    assert waivers.match(longer, [waiver]) is None
    assert waivers.match(shorter, [waiver]) is None


def test_the_line_never_matters():
    waiver = make(path="src/app.py")
    moved = finding(location="src/app.py:99", details={"file": "src/app.py", "line": 99})
    assert waivers.match(moved, [waiver]) is waiver


def test_a_waiver_without_a_path_covers_the_id_everywhere():
    waiver = make()
    other = finding(location="x/y.py:1", details={"file": "x/y.py", "line": 1})
    assert waivers.match(other, [waiver]) is waiver


def test_the_waiver_that_names_the_file_wins_over_the_general_one():
    general, specific = make(owner="general"), make(path="src/app.py", owner="specific")
    assert waivers.match(finding(), [general, specific]) is specific
    assert waivers.match(finding(), [specific, general]) is specific


def test_without_a_file_detail_the_location_is_the_path():
    trivy_like = finding(scanner="trivy", id="CVE-1", location="requirements.txt", details={})
    waiver = make(scanner="trivy", id="CVE-1", path="requirements.txt")
    assert waivers.match(trivy_like, [waiver]) is waiver


def test_nothing_matches_with_no_waivers():
    assert waivers.match(finding(), []) is None


# ---------- what may never be waived ----------


def test_a_secret_finding_is_always_refused():
    secret = finding(category="secret", scanner="trivy")
    why = waivers.refusal(secret, make(scanner="trivy"))
    assert "secret" in why


def test_a_critical_finding_needs_a_short_waiver():
    critical = finding(severity="CRITICAL")
    long_waiver = make(created=date(2026, 12, 1), expires=date(2027, 1, 1))  # 31 days
    short_waiver = make(created=date(2026, 12, 1), expires=date(2026, 12, 31))  # 30 days
    assert "30" in waivers.refusal(critical, long_waiver)
    assert waivers.refusal(critical, short_waiver) == ""


def test_a_high_finding_may_use_a_long_waiver():
    assert waivers.refusal(finding(severity="HIGH"), make()) == ""
