"""The project site: small, safe, and true.

The page is plain HTML. These tests keep it free of scripts and third-party loads, make
sure its links work, and compare every example with what the real tool prints.
"""

import html
import re
from datetime import date
from html.parser import HTMLParser
from pathlib import Path

import pytest

from devsecops_assistant import analysis, check, findings, registry, waivers

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
INDEX = SITE / "index.html"
REPO = "https://github.com/frankberlintech/devsecops-assistant"
SITE_URL = "https://frankberlintech.github.io/devsecops-assistant/"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []  # (tag, attrs dict)
        self.ids = set()
        self.pre = []
        self._in_pre = False
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        if "id" in attributes:
            self.ids.add(attributes["id"])
        if tag == "pre":
            self._in_pre = True
            self.pre.append("")
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "pre":
            self._in_pre = False
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_pre:
            self.pre[-1] += data
        if self._in_title:
            self.title += data

    def all(self, name):
        return [attributes for tag, attributes in self.tags if tag == name]


def page():
    parser = Page()
    parser.feed(INDEX.read_text(encoding="utf-8"))
    return parser


def raw():
    return INDEX.read_text(encoding="utf-8")


@pytest.fixture
def run_today(monkeypatch, capsys):
    monkeypatch.setattr(waivers, "today", lambda: date(2026, 12, 30))
    monkeypatch.delenv("ENABLED_SCANNERS", raising=False)

    def run(*argv):
        check.main([str(a) for a in argv])
        return capsys.readouterr().out

    return run


# ---------- the files ----------


def test_the_site_folder_holds_the_expected_files():
    assert INDEX.is_file()
    assert (SITE / "style.css").is_file()
    assert (SITE / "images" / "review-summary.png").is_file()


def test_the_screenshot_is_the_same_as_the_one_in_the_docs():
    docs_copy = (ROOT / "docs" / "images" / "review-summary.png").read_bytes()
    assert (SITE / "images" / "review-summary.png").read_bytes() == docs_copy


def test_the_site_is_small():
    assert INDEX.stat().st_size < 100_000
    assert sum(f.stat().st_size for f in SITE.rglob("*") if f.is_file()) < 500_000


def test_the_site_holds_no_unexpected_files():
    names = {str(f.relative_to(SITE)) for f in SITE.rglob("*") if f.is_file()}
    assert names == {
        "index.html",
        "style.css",
        "images/review-summary.png",
        "images/hero.svg",
        "images/favicon.svg",
    }


# ---------- safety: nothing runs, nothing loads from elsewhere ----------


def test_there_are_no_scripts_frames_forms_or_embeds():
    tags = {tag for tag, _ in page().tags}
    assert not tags & {"script", "iframe", "frame", "form", "object", "embed", "base", "input"}


def test_there_are_no_inline_event_handlers_or_inline_styles():
    for tag, attributes in page().tags:
        for name in attributes:
            assert not name.startswith("on"), f"<{tag}> has {name}"
            assert name != "style", f"<{tag}> has an inline style"
    assert "javascript:" not in raw().lower()


def test_the_page_sets_a_strict_content_security_policy():
    metas = [m for m in page().all("meta") if m.get("http-equiv") == "Content-Security-Policy"]
    assert len(metas) == 1
    policy = metas[0]["content"]
    assert "default-src 'none'" in policy
    assert "style-src 'self'" in policy and "img-src 'self'" in policy
    assert "'unsafe-inline'" not in policy and "'unsafe-eval'" not in policy
    assert "script-src" not in policy  # no script is allowed at all


def test_the_page_sends_no_referrer():
    names = {m.get("name"): m.get("content") for m in page().all("meta")}
    assert names.get("referrer") == "no-referrer"


def test_nothing_is_loaded_from_another_site():
    for link in page().all("link"):
        assert link["rel"] in ("stylesheet", "icon")
        assert not link["href"].startswith(("http:", "https:", "//"))
    for image in page().all("img"):
        assert not image["src"].startswith(("http:", "https:", "//"))
    assert "@import" not in (SITE / "style.css").read_text()
    assert "url(" not in (SITE / "style.css").read_text()


def test_every_outside_link_goes_to_the_project_or_its_author_on_github():
    for anchor in page().all("a"):
        target = anchor["href"]
        if target.startswith(("http://", "https://")):
            assert target.startswith("https://"), target
            assert target.startswith((REPO, "https://github.com/frankberlintech")), target


def test_outside_links_do_not_open_new_windows():
    for anchor in page().all("a"):
        assert "target" not in anchor


# ---------- links and structure ----------


def test_every_in_page_link_has_a_target():
    parsed = page()
    for anchor in parsed.all("a"):
        target = anchor["href"]
        if target.startswith("#") and target != "#":
            assert target[1:] in parsed.ids, f"no section for {target}"


def test_every_repository_file_linked_exists():
    for target in re.findall(rf'href="{re.escape(REPO)}/blob/master/([^"#]+)', raw()):
        assert (ROOT / target).is_file(), f"the site links to a file that does not exist: {target}"


def test_the_readme_anchor_linked_exists():
    assert f'href="{REPO}#connect-it-to-an-ai-client"' in raw()
    assert "## Connect it to an AI client" in (ROOT / "README.md").read_text()


def test_the_page_is_well_formed_for_browsers_and_readers():
    parsed = page()
    assert raw().startswith("<!DOCTYPE html>")
    assert 'lang="en"' in raw().split(">", 2)[1]
    assert parsed.title.strip().startswith("DevSecOps Assistant")
    assert len(parsed.all("h1")) == 1
    assert any(m.get("name") == "viewport" for m in parsed.all("meta"))
    description = next(m for m in parsed.all("meta") if m.get("name") == "description")
    assert 50 < len(description["content"]) < 200


def test_every_image_has_alt_text_and_a_size():
    for image in page().all("img"):
        assert image.get("alt", "").strip()
        assert image.get("width")
        assert (SITE / image["src"]).is_file()


def test_the_navigation_lists_the_sections():
    parsed = page()
    nav = [a["href"] for a in parsed.all("a") if a["href"].startswith("#") and a["href"] != "#top"]
    for section in ("what", "demo", "how", "safe", "accept", "use", "status"):
        assert f"#{section}" in nav
        assert section in parsed.ids


# ---------- the examples are the real output ----------


def blocks():
    return [html.unescape(text).strip("\n") for text in page().pre]


def real(run, *argv):
    return run(*argv).splitlines()


def test_the_check_output_shown_is_what_the_tool_prints(run_today):
    shown = blocks()[0].splitlines()
    assert shown[0] == "$ uv run devsecops-assistant check sample_reports"
    real_lines = real(run_today, ROOT / "sample_reports")
    for line in shown[1:]:
        if line.strip():
            assert line in real_lines, f"the site shows a line the tool does not print: {line}"
    assert any(line.startswith("RESULT: FAIL") for line in shown)


def test_the_explanation_shown_is_the_real_guided_output():
    shown = blocks()[1]
    result = analysis.analyze_report(
        ROOT / "sample_reports" / "trivy-requests-sample.json", registry.parse_enabled(None)
    )
    first = sorted(result.findings, key=lambda f: f.severity)[0]
    data = findings.present(first, detail="guided")
    steps = "\n".join(f"  {n}. {step}" for n, step in enumerate(data["what_to_do"], start=1))
    expected = f"{data['headline']}\nWhy it matters: {data['why_it_matters']}\nWhat to do:\n{steps}"
    assert shown == expected


def test_the_waiver_file_shown_matches_the_example_in_the_repository():
    shown = blocks()[2]
    example = (ROOT / "docs" / "examples" / "waivers.example.toml").read_text()
    body = "\n".join(line for line in example.splitlines() if not line.startswith("#")).strip()
    assert shown == body


def test_the_waiver_output_shown_is_what_the_tool_prints(run_today):
    shown = blocks()[3].splitlines()
    assert shown[0].startswith("$ uv run devsecops-assistant check sample_reports --waivers")
    real_lines = real(
        run_today, ROOT / "sample_reports", "--waivers", ROOT / "docs/examples/waivers.example.toml"
    )
    for line in shown[1:]:
        if line.strip():
            assert line in real_lines, f"the site shows a line the tool does not print: {line}"


def test_the_action_example_is_pinned_and_names_this_repository():
    shown = blocks()[4]
    assert "uses: frankberlintech/devsecops-assistant@<full-commit-sha>" in shown
    assert "OWNER/REPO" not in shown
    assert "full commit hash" in raw()


def test_the_exit_codes_match_the_tool():
    body = raw()
    for code in ("0", "1", "2"):
        assert f"<td><code>{code}</code></td>" in body
    assert "An error is never a pass" in body
    assert check.PASS == 0 and check.FAIL == 1 and check.ERROR == 2


def test_the_waiver_limits_stated_match_the_code():
    assert f"{waivers.MAX_CRITICAL_WINDOW_DAYS} days" in raw()
    assert "secrets can never be waived" in raw()


def test_the_scanners_named_are_the_ones_the_tool_reads():
    body = raw()
    for name in ("Trivy", "gitleaks", "Semgrep", "Checkov", "zizmor"):
        assert name in body
    assert set(registry.SCANNERS) == {"trivy", "gitleaks", "semgrep", "checkov", "zizmor"}


def test_the_status_is_honest():
    body = raw()
    assert "Early." in body
    assert "It does not run scanners" in body
    for upcoming in ("CodeQL", "baseline generator", "EPSS"):
        assert upcoming in body
    # What is listed as next must also be next in the README, so the two never disagree.
    readme = (ROOT / "README.md").read_text().split("Next:", 1)[1].split("\n## ", 1)[0]
    for upcoming in ("CodeQL", "baseline generator", "EPSS"):
        assert upcoming in readme


# ---------- privacy ----------


def test_the_site_holds_no_personal_contact_details_or_secrets():
    text = raw() + (SITE / "style.css").read_text()
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text)
    assert "tel:" not in text and "mailto:" not in text
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text)
    assert not re.search(r"AKIA[0-9A-Z]{16}", text)


def test_the_site_says_it_loads_nothing_from_other_sites():
    assert "loads nothing from other sites" in raw()


# ---------- publishing ----------


def workflow():
    return (ROOT / ".github" / "workflows" / "pages.yml").read_text()


def test_the_workflow_publishes_only_the_site_folder():
    text = workflow()
    assert re.search(r"(?m)^\s+path: site\s*$", text)
    assert 'paths:\n      - "site/**"' in text
    assert "branches: [master]" in text


def test_the_workflow_runs_on_the_default_branch_and_by_hand_only():
    text = workflow()
    assert "pull_request" not in text  # a pull request must never publish the site
    assert "workflow_dispatch" in text


def test_the_workflow_deploys_through_the_pages_environment_one_at_a_time():
    text = workflow()
    assert "name: github-pages" in text
    assert re.search(
        r"(?m)^concurrency:\s*\n\s+group: pages\s*\n\s+cancel-in-progress: false", text
    )
    assert text.count("timeout-minutes:") == 2


def test_the_workflow_uses_only_three_actions_and_no_secrets():
    text = workflow()
    used = re.findall(r"uses:\s*(\S+)", text)
    assert [u.split("@")[0] for u in used] == [
        "actions/checkout",
        "actions/upload-pages-artifact",
        "actions/deploy-pages",
    ]
    assert "secrets." not in text and "${{ github.event" not in text


# ---------- the record and the links to the site ----------


def test_the_decision_record_exists_and_is_indexed():
    (record,) = (ROOT / "docs" / "adr").glob("0017-*.md")
    text = record.read_text()
    assert text.startswith("# 0017. ")
    assert "- Status: Accepted" in text
    for heading in ("## Context", "## Decision", "## Consequences"):
        assert heading in text
    assert SITE_URL in text
    assert (
        "[0017](0017-publish-a-static-project-site.md)"
        in (ROOT / "docs" / "adr" / "README.md").read_text()
    )


def test_the_readme_links_to_the_site():
    assert f"[Project site]({SITE_URL})" in (ROOT / "README.md").read_text()


# ---------- polish: country only, graphics that stay safe ----------


def test_the_footer_names_the_country_but_not_the_city():
    text = raw()
    assert "Nigeria" in text
    for city in ("Owerri", "Imo"):
        assert city not in text
    assert "Owerri" not in (ROOT / "README.md").read_text()


def test_the_hero_picture_and_the_icon_are_local_and_described():
    hero = next(i for i in page().all("img") if i["src"] == "images/hero.svg")
    assert len(hero["alt"]) > 20
    icons = [lk for lk in page().all("link") if "icon" in lk.get("rel", "")]
    assert [i["href"] for i in icons] == ["images/favicon.svg"]


@pytest.mark.parametrize("name", ["hero.svg", "favicon.svg"])
def test_the_svg_files_hold_no_scripts_or_outside_references(name):
    svg = (SITE / "images" / name).read_text().lower()
    assert svg.lstrip().startswith("<svg")
    for bad in (
        "<script",
        "onload",
        "onclick",
        "javascript:",
        "http://www.w3.org/1999/xlink",
        "<image",
        "<foreignobject",
    ):
        assert bad not in svg
    assert not re.search(r"(href|src)\s*=\s*[\"']https?:", svg)
    assert not re.search(r"url\(\s*[\"']?https?:", svg)


def test_decorative_icons_are_hidden_from_screen_readers():
    text = raw()
    assert text.count("<svg") >= 4
    assert text.count("<svg") == text.count('<svg aria-hidden="true"')
