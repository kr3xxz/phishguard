"""The web page of v1.3.2: on a wide screen it uses the screen, and gives up nothing for it.

What can be tested as text is tested here: the two blocks that the template needs so that a wide
screen can set things side by side, that the order of the page is the one of 1.3.1, and the rules
of the stylesheet for the wide window, the ordinary window and the phone. Where the boxes really
stand was measured in a browser (``scratch/tools/v131_shots.mjs``; ``docs/PROGRESS.md``, v1.3.2).
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from phishguard.web import app as web_app

PHISHING_LIKE = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
STATIC = Path(web_app.__file__).parent / "static"


@pytest.fixture
def client(tiny_model_dir):
    application = web_app.create_app(model_dir=tiny_model_dir)
    application.config["TESTING"] = True
    return application.test_client()


def _submit(client, url: str) -> str:
    page = client.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    return client.post("/", data={"url": url, "csrf_token": token}).get_data(as_text=True)


class _Outline(HTMLParser):
    """Which element stands in which, and in what order they come. An element is named by its tag
    and its id, or else its first class: ``section#result``, ``div.summary``, ``main``."""

    WITHOUT_END = {"meta", "link", "input"}

    def __init__(self) -> None:
        super().__init__()
        self.open: list[str] = []
        self.parents: dict[str, str] = {}
        self.order: list[str] = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        name = f"{tag}#{attributes['id']}" if attributes.get("id") else f"{tag}.{attributes['class'].split()[0]}" if attributes.get("class") else tag
        self.parents.setdefault(name, self.open[-1] if self.open else "")
        self.order.append(name)
        if tag not in self.WITHOUT_END:
            self.open.append(name)

    def handle_endtag(self, tag):
        for index in range(len(self.open) - 1, -1, -1):
            if re.split(r"[#.]", self.open[index])[0] == tag:
                del self.open[index:]
                break


def _outline(page: str) -> _Outline:
    outline = _Outline()
    outline.feed(page)
    assert outline.open == [], outline.open  # every element that was opened is closed
    return outline


def _block(css: str, opening: str) -> str:
    """The text between the braces that follow ``opening`` in a stylesheet."""
    start = css.index("{", css.index(opening)) + 1
    depth, position = 1, start
    while depth:
        depth += {"{": 1, "}": -1}.get(css[position], 0)
        position += 1
    return css[start : position - 1]


# --------------------------------------------------------------------------------------------------
# the two blocks of the template
# --------------------------------------------------------------------------------------------------


def test_the_outline_reads_a_page_as_it_is_built():
    outline = _outline('<main><div class="a b"><input id="x"><p class="c">text</p><svg class="s"><rect class="r"/><g><title>t</title></g></svg></div><section id="z"></section></main>')
    assert outline.parents == {"main": "", "div.a": "main", "input#x": "div.a", "p.c": "div.a", "svg.s": "div.a", "rect.r": "svg.s", "g": "svg.s", "title": "g", "section#z": "main"}
    assert outline.order == ["main", "div.a", "input#x", "p.c", "svg.s", "rect.r", "g", "title", "section#z"]


def test_on_the_first_visit_the_question_is_one_block_and_the_explanation_stands_beside_it(client):
    outline = _outline(client.get("/").get_data(as_text=True))
    assert outline.parents["div.start"] == "main" and outline.parents["section.how"] == "main"
    assert [outline.parents[name] for name in ("div.hero", "form#check", "section.examples")] == ["div.start"] * 3
    parts = ("div.start", "div.hero", "form#check", "input#url", "section.examples", "section.how")
    assert [name for name in outline.order if name in parts] == list(parts)  # the order of 1.3.1


def test_a_result_is_a_summary_and_its_reasons_in_the_order_of_before(client):
    outline = _outline(_submit(client, PHISHING_LIKE))
    assert "div.start" not in outline.parents and "section.how" not in outline.parents
    assert [outline.parents[name] for name in ("div.summary", "div.why", "p.note")] == ["section#result"] * 3
    assert [outline.parents[name] for name in ("div.verdict", "p.address", "div.probability")] == ["div.summary"] * 3
    # The order in which the page is read and tabbed through is the one of 1.3.1. On a wide screen the note stands
    # under the summary and not after the reasons; it holds nothing that can take the focus.
    parts = ("div.hero", "form#check", "input#url", "section#result", "div.summary", "div.verdict", "h2#verdict", "p.address", "div.probability", "div.why", "ul.reasons", "p.note", "section.examples")
    assert [name for name in outline.order if name in parts] == list(parts)
    note = _submit(client, PHISHING_LIKE)
    note = note[note.index('<p class="note">') : note.index("</section>", note.index('<p class="note">'))]
    assert "<button" not in note and "<input" not in note and "tabindex" not in note


def test_a_card_without_a_result_has_no_summary_and_stays_one_column(client):
    outline = _outline(_submit(client, "not a url at all"))
    assert "div.summary" not in outline.parents and "div.why" not in outline.parents
    assert outline.parents["div.verdict"] == "section#result" and outline.parents["p.message"] == "section#result"


# --------------------------------------------------------------------------------------------------
# the stylesheet: a wide window, an ordinary one, a phone
# --------------------------------------------------------------------------------------------------


def test_a_wide_window_gets_the_width_of_the_screen_and_two_columns():
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    wide = _block(css, "@media (min-width: 68rem)")
    # as wide as the window less a margin on each side, and no wider than a line of sight can take in
    assert re.search(r"main,\s*\.foot \{\s*width: min\(100% - 2 \* var\(--gutter\), 110rem\);", wide)
    assert re.search(r"--gutter: clamp\(1rem, 4vw, 4rem\);", css)
    # first visit: the question and the explanation side by side, in the middle of the height of the screen
    first = _block(wide, ".is-fresh main {")
    assert "display: grid" in first and "grid-template-columns:" in first and "align-content: center" in first
    # a result: the summary and the reasons side by side in one card
    card = _block(wide, ".card:not(.risk-error) {")
    assert "display: grid" in card and "grid-template-columns:" in card
    assert re.search(r"\.why \{[^}]*grid-column: 2;", wide) and re.search(r"\.summary \{[^}]*grid-column: 1;", wide)
    assert re.search(r"\.note \{[^}]*grid-column: 1;", wide)


def test_the_ordinary_window_and_the_phone_keep_the_layout_of_1_3_1():
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    outside = css.replace(_block(css, "@media (min-width: 68rem)"), "")
    # the column of 1.3.1, and nothing about columns side by side outside the block for the wide window
    assert re.search(r"main,\s*\.foot \{\s*width: min\(100% - 2rem, 44rem\);", outside)
    assert ".is-fresh main" not in outside and ".summary" not in outside and "110rem" not in outside
    phone = _block(css, "@media (max-width: 34rem)")
    assert ".reason {" in phone and ".strength {" in phone and ".why-key {" in phone
    # there is exactly one block for the wide window: its rules are not scattered
    assert css.count("@media (min-width:") == 1


def test_nothing_is_given_up_for_the_width():
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    # no element is moved out of the order of the document
    assert not re.search(r"(?<![\w-])order\s*:", css) and "row-reverse" not in css and "column-reverse" not in css
    # lines of text keep a length that can be read, however wide the window
    assert re.search(r"\.lead \{[^}]*max-width:", css) and re.search(r"\.disclaimer \{[^}]*max-width: 44rem;", css)
    assert re.search(r"\.why-note \{[^}]*max-width: 44rem;", css)  # the width of the column of 1.3.1
    assert re.search(r"\nh1 \{[^}]*max-width:", css)
    # the type grows a little with the wide screen and never falls under the size the reader has set
    wide = _block(css, "@media (min-width: 68rem)")
    assert re.search(r"html \{\s*font-size: clamp\(100%, [^;]*vw[^;]*\);", wide) and "font-size: clamp(100%" not in css.replace(wide, "")
    # and what 1.3.1 promised still holds in the same file
    reduced = css[css.index("prefers-reduced-motion: reduce") :]
    assert "animation: none !important" in reduced[:600] and "infinite" not in css and "url(" not in css
