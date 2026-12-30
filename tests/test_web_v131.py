"""The web page of v1.3.1: a redesign that keeps every safety property of the page.

What the redesign adds is tested here; what it must not lose is tested in ``test_web.py`` and
``test_web_v12.py``, which pass unchanged.

* Animation is CSS only. The page still has no script, no inline style and no link, and the
  stylesheet loads nothing. Positions that depend on the result are attributes of inline SVG.
* The probability is drawn as a meter that is cut at both thresholds of the model. The numbers of
  the drawing are the model's: a test compares them. The native ``<meter>`` stays for assistive
  technology, and the level that is marked is the one the model gave.
* A reason has a bar for its weight next to the strongest reason of the same result. The bar starts
  in the middle and points right for what raises the risk and left for what lowers it.
* The colours can be read in the light and in the dark theme (measured, not judged by eye).
* Examples are buttons of the form. The server keeps their addresses; a button sends only a key.
* After a check the verdict takes the focus, not the input, and the headline of the first visit
  makes room for the result.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from phishguard import config
from phishguard.predict import get_model
from phishguard.web import app as web_app

PHISHING_LIKE = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
LEGITIMATE_LIKE = "https://www.gardenbooks12.com"
STATIC = Path(web_app.__file__).parent / "static"
NUMBER = r"([0-9]+\.[0-9])"  # a percentage as the page prints it, with one decimal


def _saved_version() -> str | None:
    path = config.MODELS_DIR / config.METADATA_FILENAME
    return json.loads(path.read_text(encoding="utf-8")).get("model_version") if path.is_file() else None


needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file() or _saved_version() != config.MODEL_VERSION,
    reason="run scripts/run_all.ps1 first (no model of this release in models/)",
)


@pytest.fixture
def client(tiny_model_dir):
    application = web_app.create_app(model_dir=tiny_model_dir)
    application.config["TESTING"] = True
    return application.test_client()


def _token(client) -> str:
    page = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def _submit(client, url: str):
    return client.post("/", data={"url": url, "csrf_token": _token(client)})


def _pages(client) -> dict[str, str]:
    """The states of the page with a model: empty, two results, an input that cannot be analysed, an example."""
    return {
        "empty": client.get("/").get_data(as_text=True),
        "result": _submit(client, PHISHING_LIKE).get_data(as_text=True),
        "other result": _submit(client, LEGITIMATE_LIKE).get_data(as_text=True),
        "error": _submit(client, "not a url at all").get_data(as_text=True),
        "example": client.post("/", data={"example": web_app.EXAMPLES[0].key, "url": "", "csrf_token": _token(client)}).get_data(as_text=True),
    }


def _is_clean(page: str) -> None:
    """Nothing in the page runs, nothing is styled in place, nothing can be followed, nothing comes from elsewhere."""
    assert "<script" not in page and "javascript:" not in page
    assert "<style" not in page and " style=" not in page
    assert "<a " not in page and "<a>" not in page
    assert not re.search(r"\son[a-z]+\s*=", page)  # onclick=, onload=, ...
    assert 'href="http' not in page and 'src="http' not in page and "xlink:href" not in page and "xmlns" not in page
    # the only things the page refers to are its own stylesheet and its own icon
    assert sorted(re.findall(r'(?:href|src)="([^"]*)"', page)) == ["/static/favicon.svg", "/static/style.css"]


# --------------------------------------------------------------------------------------------------
# what the redesign must not lose
# --------------------------------------------------------------------------------------------------


def test_no_state_of_the_page_has_a_script_an_inline_style_a_link_or_an_event_handler(client):
    for name, page in _pages(client).items():
        try:
            _is_clean(page)
        except AssertionError as error:
            raise AssertionError(f"the page '{name}': {error}") from error


def test_the_page_for_a_missing_model_is_as_clean_and_offers_nothing_that_cannot_work(tmp_path):
    from phishguard import predict as predict_module

    predict_module.clear_model_cache()
    client = web_app.create_app(model_dir=tmp_path).test_client()
    page = client.get("/").get_data(as_text=True)
    _is_clean(page)
    assert "phishguard train" in page
    assert re.search(r'<section id="result" class="card risk-error" role="alert"[^>]*>', page)
    assert 'name="example"' not in page and 'class="gauge"' not in page and 'class="how"' not in page
    assert page.count(" autofocus") == 1 and " autofocus" not in re.search(r'<input id="url"[^>]*>', page).group(0)


def test_the_stylesheet_animates_without_loading_anything_and_can_be_told_to_keep_still():
    css = (STATIC / "style.css").read_text(encoding="utf-8")
    assert "@keyframes" in css and "animation" in css and "transition" in css
    # nothing is fetched by the stylesheet: no image, no font, no other sheet
    assert "url(" not in css and "@import" not in css and "http" not in css and "@font-face" not in css
    assert "expression(" not in css and "behavior:" not in css
    # motion is an addition: a reader who asked for less gets none
    reduced = css[css.index("prefers-reduced-motion: reduce") :]
    assert "animation: none !important" in reduced[:600] and "transition: none !important" in reduced[:600]
    assert "infinite" not in css  # nothing keeps moving: every animation plays once and ends
    assert "prefers-color-scheme: dark" in css and ":focus-visible" in css and "forced-colors: active" in css


def test_the_icon_of_the_page_comes_from_the_app_itself(client):
    response = client.get("/static/favicon.svg")
    assert response.status_code == 200 and response.mimetype == "image/svg+xml"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    icon = response.get_data(as_text=True)
    assert icon.lstrip().startswith("<svg") and "<script" not in icon and "http://www.w3.org/2000/svg" in icon
    assert icon.count("http") == 1  # the namespace, which is a name and not an address that is fetched
    assert 'rel="icon" href="/static/favicon.svg"' in client.get("/").get_data(as_text=True)


# --------------------------------------------------------------------------------------------------
# colours
# --------------------------------------------------------------------------------------------------


def _themes() -> dict[str, dict[str, str]]:
    """The colours that the stylesheet declares: the light theme, and the dark theme laid over it."""
    css = (STATIC / "style.css").read_text(encoding="utf-8")

    def read(start: int) -> dict[str, str]:
        opening = css.index(":root {", start)
        return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-f]{6})\s*;", css[opening : css.index("}", opening)]))

    light, dark = read(0), read(css.index("prefers-color-scheme: dark"))
    return {"light": light, "dark": {**light, **dark}, "dark only": dark}


def _contrast(first: str, second: str) -> float:
    """Contrast ratio of two colours as WCAG 2 defines it (1 to 21)."""

    def luminance(colour: str) -> float:
        channels = [int(colour[index : index + 2], 16) / 255 for index in (1, 3, 5)]
        red, green, blue = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_the_contrast_measure_is_the_one_of_the_standard():
    assert _contrast("#000000", "#ffffff") == pytest.approx(21.0)
    assert _contrast("#777777", "#ffffff") == pytest.approx(4.48, abs=0.01)  # the well-known grey that just misses 4.5
    assert _contrast("#ffffff", "#ffffff") == pytest.approx(1.0)


TEXT = [  # text: at least 4.5 to 1
    ("ink", "surface"), ("ink", "page"), ("ink", "inset"), ("ink", "accent-wash"),
    ("ink-2", "surface"), ("ink-2", "page"), ("ink-2", "inset"),
    ("on-accent", "accent"), ("on-accent", "accent-strong"), ("accent", "page"),
    ("ink", "low-wash"), ("ink", "medium-wash"), ("ink", "high-wash"),
]  # fmt: skip
MARKS = [  # things that are not text but must be seen: at least 3 to 1
    ("accent", "surface"), ("accent", "accent-wash"), ("edge", "surface"), ("edge", "page"),
    ("low", "surface"), ("medium", "surface"), ("high", "surface"),
    ("on-status", "low"), ("on-status", "medium"), ("on-status", "high"),
]  # fmt: skip


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_text_and_marks_can_be_read_in_both_themes(theme):
    colours = _themes()[theme]
    for least, pairs in ((4.5, TEXT), (3.0, MARKS)):
        for foreground, background in pairs:
            ratio = _contrast(colours[foreground], colours[background])
            assert ratio >= least, f"{theme}: {foreground} on {background} is {ratio:.2f} to 1, under {least}"
    for level in ("low", "medium", "high"):  # the filled part of the meter stands out from the rest of its track
        assert _contrast(colours[level], colours[f"{level}-wash"]) >= 2.0, (theme, level)


def test_the_dark_theme_is_chosen_colour_by_colour_and_the_risk_colours_are_the_measured_ones():
    themes = _themes()
    assert set(themes["dark only"]) == set(themes["light"])  # no colour of the dark theme is left to the light one
    # These six were measured for readers who see colours differently (D-099): changing one means measuring again.
    assert {level: themes["light"][level] for level in ("low", "medium", "high")} == {"low": "#00947a", "medium": "#c58700", "high": "#d93a3b"}
    assert {level: themes["dark"][level] for level in ("low", "medium", "high")} == {"low": "#00a386", "medium": "#cf9000", "high": "#e5484d"}


# --------------------------------------------------------------------------------------------------
# the probability against both thresholds
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("probability", "low", "high", "expected"),
    [
        (0.679, 45.39, 82.58, {"value": "67.9", "low": "45.4", "high": "82.6", "medium_width": "37.2", "high_width": "17.4"}),
        (0.0, 40.0, 70.0, {"value": "0.0", "low": "40.0", "high": "70.0", "medium_width": "30.0", "high_width": "30.0"}),
        (1.0, 40.0, 70.0, {"value": "100.0", "low": "40.0", "high": "70.0", "medium_width": "30.0", "high_width": "30.0"}),
        (1.7, -5.0, 140.0, {"value": "100.0", "low": "0.0", "high": "100.0", "medium_width": "100.0", "high_width": "0.0"}),  # kept inside the track
        (0.5, 80.0, 60.0, {"value": "50.0", "low": "60.0", "high": "60.0", "medium_width": "0.0", "high_width": "40.0"}),  # thresholds out of order
    ],
)
def test_the_gauge_is_the_probability_and_the_two_thresholds_in_percent_of_the_track(probability, low, high, expected):
    gauge = web_app.gauge(probability, low, high)
    assert {key: gauge[key] for key in expected} == expected
    # the three zones fill the track exactly
    assert float(gauge["low"]) + float(gauge["medium_width"]) + float(gauge["high_width"]) == pytest.approx(100.0, abs=0.11)


def test_a_zone_gets_its_name_in_its_middle_unless_it_is_too_narrow_for_one():
    usual = web_app.gauge(0.5, 45.39, 82.58)
    assert usual["zones"] == [{"name": "Low", "middle": "22.7"}, {"name": "Medium", "middle": "64.0"}, {"name": "High", "middle": "91.3"}]
    assert (usual["low_anchor"], usual["high_anchor"]) == ("middle", "middle")
    # thresholds close together: no room for 'Medium', and the two numbers turn away from each other
    close = web_app.gauge(0.5, 80.0, 88.0)
    assert [zone["name"] for zone in close["zones"]] == ["Low", "High"]
    assert (close["low_anchor"], close["high_anchor"]) == ("end", "start")
    assert [zone["name"] for zone in web_app.gauge(0.5, 5.0, 95.0)["zones"]] == ["Medium"]


def test_the_drawing_of_a_result_shows_the_numbers_of_the_model_and_keeps_the_meter(client, tiny_model_dir):
    trained, _ = get_model(tiny_model_dir)
    low, high = 100 * trained.threshold_low, 100 * trained.threshold
    page = _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert '<label class="stat-label" for="probability">Probability of phishing</label>' in page
    shown = float(re.search(rf'<strong class="stat-value">{NUMBER}%</strong>', page).group(1))
    # the native element is still there, for a screen reader, with the same three numbers
    meter = re.search(rf'<meter id="probability" class="visually-hidden"[^>]*low="{NUMBER}"[^>]*high="{NUMBER}"[^>]*value="{NUMBER}"', page)
    assert meter and float(meter.group(3)) == shown
    assert float(meter.group(1)) == pytest.approx(low, abs=0.06) and float(meter.group(2)) == pytest.approx(high, abs=0.06)
    # the drawing is for the eye and says the same
    gauge = page[page.index('<svg class="gauge"') : page.index("</svg>", page.index('<svg class="gauge"'))]
    assert 'aria-hidden="true"' in gauge[:200]
    assert float(re.search(rf'class="gauge-fill"[^>]*width="{NUMBER}%"', gauge).group(1)) == shown
    assert float(re.search(rf'class="gauge-marker" cx="{NUMBER}%"', gauge).group(1)) == shown
    assert [float(value) for value in re.findall(rf'class="gauge-cut" x1="{NUMBER}%"', gauge)] == [pytest.approx(low, abs=0.06), pytest.approx(high, abs=0.06)]
    assert float(re.search(rf'class="zone zone-low"[^>]*width="{NUMBER}%"', gauge).group(1)) == pytest.approx(low, abs=0.06)
    assert float(re.search(rf'class="zone zone-high" x="{NUMBER}%"', gauge).group(1)) == pytest.approx(high, abs=0.06)
    assert [float(value) for value in re.findall(rf'class="tick-label"[^>]*>{NUMBER}%<', gauge)] == [pytest.approx(low, abs=0.06), pytest.approx(high, abs=0.06)]
    # the level that is marked is the one the model gave; the page does not work it out again from rounded numbers
    names = re.findall(r'class="zone-name[^"]*"[^>]*>([A-Za-z]+)<', gauge)
    assert names == [zone["name"] for zone in web_app.gauge(shown / 100, low, high)["zones"]]
    assert "risk-high" in page and re.findall(r'class="zone-name is-active"[^>]*>([A-Za-z]+)<', gauge) == [name for name in names if name == "High"]
    # and what the drawing shows is said in words for a reader who cannot see it
    said = re.search(rf'<p class="visually-hidden">Medium risk starts at {NUMBER}%, High risk at {NUMBER}%\.</p>', page)
    assert said and (float(said.group(1)), float(said.group(2))) == (pytest.approx(low, abs=0.06), pytest.approx(high, abs=0.06))


def test_an_input_that_cannot_be_analysed_gets_no_gauge_and_no_reasons(client):
    page = _submit(client, "not a url at all").get_data(as_text=True)
    assert "risk-error" in page and 'class="gauge"' not in page and "<meter" not in page and 'class="reason ' not in page


# --------------------------------------------------------------------------------------------------
# the weight of a reason
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("weights", "expected"),
    [
        ([3.0, -1.5, 0.3], [100, 50, 10]),
        ([-4.0, 4.0], [100, 100]),
        ([2.0, 0.01], [100, 4]),  # a bar is never too short to be seen
        ([0.0, 0.0], [4, 4]),
        ([], []),
    ],
)
def test_the_strength_of_a_reason_is_its_weight_relative_to_the_strongest(weights, expected):
    assert web_app.reason_strengths(weights) == expected


def test_a_bar_starts_in_the_middle_and_points_right_for_what_raises_the_risk_and_left_for_what_lowers_it():
    reasons = [{"direction": "increases", "weight": 3.0}, {"direction": "decreases", "weight": -1.5}, {"direction": "increases", "weight": 0.3}]
    assert web_app.reason_bars(reasons) == [
        {"strength": 100, "x": "50.0", "width": "50.0"},
        {"strength": 50, "x": "25.0", "width": "25.0"},
        {"strength": 10, "x": "50.0", "width": "5.0"},
    ]
    assert web_app.reason_bars([]) == []


def test_every_reason_of_a_result_has_a_bar_of_its_weight(client):
    for url, least in ((PHISHING_LIKE, 3), (LEGITIMATE_LIKE, 1)):
        page = _submit(client, url).get_data(as_text=True)
        rows = re.findall(r'<li class="reason (increases|decreases)">(.*?)</li>', page, flags=re.S)
        assert len(rows) >= least and page.count('class="strength" aria-hidden="true"') == len(rows)
        widths = []
        for direction, row in rows:
            x, width = (float(value) for value in re.search(rf'class="strength-fill" x="{NUMBER}%"[^>]*width="{NUMBER}%"', row).groups())
            assert x == 50.0 if direction == "increases" else x + width == pytest.approx(50.0)
            assert (f"{direction} the risk" in row) and (("decreases" if direction == "increases" else "increases") + " the risk" not in row)
            widths.append(width)
        assert widths[0] == 50.0 and min(widths) >= 2.0  # the strongest fills its half; none is too short to be seen
        assert widths == sorted(widths, reverse=True)  # the reasons come strongest first, as before


# --------------------------------------------------------------------------------------------------
# examples
# --------------------------------------------------------------------------------------------------


def test_examples_are_buttons_of_the_form_that_send_a_key_and_not_an_address(client):
    page = client.get("/").get_data(as_text=True)
    assert '<form method="post" action="/" id="check"' in page
    assert len(web_app.EXAMPLES) == 4 and len({example.key for example in web_app.EXAMPLES}) == 4
    for example in web_app.EXAMPLES:
        assert re.search(rf'<button type="submit" name="example" value="{example.key}" form="check" formnovalidate[^>]*>', page), example.key
        assert example.label in page
        assert example.url not in page  # an address appears on the page only once it has been analysed
    assert page.count('name="example"') == 4


def test_an_example_is_analysed_like_an_address_that_was_typed(client):
    example = web_app.EXAMPLES[0]
    response = client.post("/", data={"example": example.key, "url": "something else", "csrf_token": _token(client)})
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert f"<code>{example.url}</code>" in page and f'value="{example.url}"' in page  # shown, and left in the field to edit
    assert 'class="card risk-' in page and "something else" not in page
    typed = _submit(client, example.url).get_data(as_text=True)
    verdict = re.search(r'class="card (risk-[a-z]+)"', page).group(1)
    assert verdict == re.search(r'class="card (risk-[a-z]+)"', typed).group(1)
    # the button of the example that is shown says so; the others do not
    assert page.count('aria-current="true"') == 1 and typed.count('aria-current="true"') == 1
    assert re.search(rf'value="{example.key}" form="check" formnovalidate class="chip" aria-current="true"', page)


def test_an_example_needs_the_form_token_and_an_unknown_key_is_refused(client):
    key = web_app.EXAMPLES[0].key
    client.get("/")
    assert client.post("/", data={"example": key}).status_code == 400
    assert client.post("/", data={"example": key, "csrf_token": "wrong"}).status_code == 400
    response = client.post("/", data={"example": "no-such-example", "csrf_token": _token(client)})
    assert response.status_code == 400 and "example" in response.get_data(as_text=True).lower()
    assert "no-such-example" not in response.get_data(as_text=True)  # what was sent is not echoed


def test_the_examples_are_addresses_that_the_documents_of_the_project_already_show():
    # nothing new is invented for the page: each example is an address of the README
    readme = (config.PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    for example in web_app.EXAMPLES:
        assert example.url in readme, example.key


@needs_real_model
def test_with_the_released_model_the_examples_show_every_risk_level():
    from phishguard.predict import predict

    levels = {example.key: predict(example.url).risk_level for example in web_app.EXAMPLES}
    assert levels == {"signin": "Low", "blog": "Medium", "lookalike": "High", "ip": "High"}


# --------------------------------------------------------------------------------------------------
# where the focus goes, and what the page is called
# --------------------------------------------------------------------------------------------------


def test_the_empty_page_puts_the_cursor_in_the_field_and_after_a_check_the_verdict_takes_the_focus(client):
    empty = client.get("/").get_data(as_text=True)
    field = re.search(r'<input id="url"[^>]*>', empty).group(0)
    assert " autofocus" in field and 'inputmode="url"' in field and 'enterkeyhint="go"' in field
    assert 'id="result"' not in empty and "<title>PhishGuard</title>" in empty
    for page in (_submit(client, PHISHING_LIKE).get_data(as_text=True), _submit(client, "not a url at all").get_data(as_text=True)):
        # A screen reader starts at the verdict, and on a phone no keyboard opens over it. The verdict is a short
        # line near the top of the card: the browser does not have to scroll a card that is taller than the screen.
        assert " autofocus" not in re.search(r'<input id="url"[^>]*>', page).group(0)
        assert re.search(r'<h2 id="verdict" tabindex="-1" autofocus>', page)
        assert page.count(" autofocus") == 1 and page.count("tabindex=") == 1
    # the card comes right after the form, so that two steps back with the keyboard reach the field again
    result = _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert result.index("</form>") < result.index('<section id="result"') < result.index('name="example"')


def test_the_first_visit_explains_how_it_works_and_a_result_is_not_pushed_down_by_that(client):
    empty, result = client.get("/").get_data(as_text=True), _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert '<body class="is-fresh">' in empty and 'class="how"' in empty and "How it works" in empty
    assert '<body class="has-result">' in result and 'class="how"' not in result
    # the large headline is for the first visit; after a check it is still there for a screen reader, but not shown
    assert '<div class="hero">' in empty and '<div class="hero visually-hidden">' in result
    # the page says the same about itself in both states: what it reads, and what it never does
    for page in (empty, result):
        assert "Paste a web address to see whether its text looks like phishing." in page
        assert "PhishGuard never opens, resolves or contacts the address you enter." in page


def test_the_title_of_the_page_names_the_level_after_a_check(client):
    assert "<title>High risk · PhishGuard</title>" in _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert "<title>PhishGuard</title>" in _submit(client, "not a url at all").get_data(as_text=True)


def test_the_card_names_itself_and_keeps_the_sentences_that_the_documents_quote(client):
    page = _submit(client, PHISHING_LIKE).get_data(as_text=True)
    assert re.search(r'<section id="result" class="card risk-high"[^>]*aria-labelledby="verdict"', page)
    assert '<h2 id="verdict" tabindex="-1" autofocus>This address looks like phishing</h2>' in page
    assert "Analysis of the URL text only; the link was not visited." in page
    assert '"Low risk" means nothing suspicious was found in the text of the address. It does not mean the site is safe.' in page
    assert "increases the risk" in page and "High risk" in page
